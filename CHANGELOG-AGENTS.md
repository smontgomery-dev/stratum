# Stratum agent change log

Shared log for every agent (Codex, ChatGPT, Claude). Rules and pickup steps are in [AGENTS.md](AGENTS.md); the current work queue is [docs/agents/NEXT.md](docs/agents/NEXT.md). Run `python handoff.py --since <commit>` to see the newest entry on each branch. Older entries including the 2026-12-17 shared base handoff are in [docs/agents/CHANGELOG-AGENTS-archive.md](docs/agents/CHANGELOG-AGENTS-archive.md) (search it, do not read it in full).

- Entry heading `## YYYY-MM-DD · <Claude|Codex> · <title>`, newest on top. Fields: branch with base and tip, `API and data`, `Migrations`, `Checks`, `- Next —`, `- Watch —`, plus public `- Feature —` / `- Fix —` lines for release notes.
- Migration numbers in use: 001–060, 063 and up to 077 (200 `claude/managed-rotation` accounts Stratum makes for itself on devices, 199 `claude/quarantine-network` the quarantine network of a site, 198 `claude/vxlan-fabric` the last reading of a Nexus fabric switch, 197 `claude/site-to-site-vpn`, 195 `claude/meraki-managed` logins Stratum makes and changes itself, 194 `claude/watchguard-setup` Stratum's own administrator on a Firebox, 196 `claude/relay-web-page` the relay's own page on TCP 447, 190 to 193 `claude/flare-next` Flare's watch over firewalls, threat levels, trial and monthly report, 183 `claude/flare-unifi-watchguard` Flare's list on UniFi gateways, 182 `claude/flare-paloalto` Flare's address database, 181 `claude/flare-paloalto` Flare's rules on Meraki, 180 `claude/flare-hits` hits on Flare's list and false positives, 179 `claude/flare-fortigate` addresses that give the Flare list, 178 `claude/stratum-flare` addresses firewalls reported, 177 `claude/lookalike-domains` lookalikes of domains, 176 `claude/relay-reboot-logs` restarts and logs of relays, 175 `claude/segmentation` purposes of networks and accepted gaps, 174 `claude/unusual-behavior`, 173 `claude/meraki-firewall-sites` firewalls read from the Meraki dashboard, 172 `claude/connector-visibility` history of a connector, 171 `claude/connector-plugins` visits to decoys, 170 `claude/stratum-intake` where a copy is in use, 169 `claude/connector-plugins` plugins, 168 `claude/connector-fleet` fleet list, 167 `claude/connector-ship-swap` boxes in stock and swaps, 166 `claude/connector-serials` serial numbers of sensors, 165 `claude/sensor-dns-blocking` DNS blocking, 163 `claude/firewall-threat-feeds` threat lists for firewalls, 162 `claude/security-alert-marks` marks, 164 `claude/fortigate-quarantine`, 161 `claude/detection-chain` security profiles of a firewall, 160 `claude/call-quality` call quality, 148 `claude/dns-lookups` DNS lookups per client, 147 `claude/threat-intel-all` threat lists, 146 `claude/intrusion-any-traffic` detection on logs and any mirror, 143 `claude/dhcp-dns-autotrust` roles of DHCP/DNS agents, 141 `claude/intrusion-preset` presets and findings of intrusion detection, 142 `claude/mark-devices-offline` devices marked offline, 145 `claude/capacity-unifi` DHCP ranges of a device, 140 `claude/server-side-sign-in` device sign-ins from the server, 139 `claude/intrusion-detection` intrusion detection, 138 `claude/wireless-config` Wi-Fi access, 137 `claude/firewall-config` firewall access, 136 `claude/decrypted-traffic` decrypted traffic, 135 `claude/connector-projection` projected connector traffic, 131 `claude/auto-quarantine` quarantine recommendations, 132 `claude/firewall-rule-cleanup` firewall rules, 134 `claude/change-timeline` device restarts, 129 `claude/firewall-log-tabs` firewall event details, 126 `claude/replace-switch` replaced switches, 128 `claude/rotate-credentials` switch password rotation, 127 `claude/cable-optic-health` cable and optic health, 125 `claude/capacity-forecast` capacity forecasts, 123 `claude/agent-hardening-2` agent release, 122 `claude/client-vpn` client VPN sessions, 121 `claude/ping-test` ping tests, 120 `claude/client-quarantine` client quarantine, 119 `claude/bulk-port-changes` bulk approval requests, 117 `claude/notes` notes, 116 `claude/connector-listeners` what connectors receive, 115 `claude/authentication`, 114 `claude/rogue-dhcp-arp` DHCP servers and ARP bindings, 113 `claude/packet-capture` packet captures, 112 `claude/network-search` client places, 111 `claude/device-testing` real device tests, 110 `claude/synthetic-monitoring` synthetic checks, 109 `claude/mobile-app` phone app, 101 `claude/flow-analysis` flow analysis, 102 `claude/ipam` subnets, DHCP scopes and address conflicts, 106 `claude/scheduled-reports` weekly reports, 103 `claude/audit-log` audit address and request, 105 `claude/change-approvals` change approvals, 100 `claude/firmware-rollouts` site firmware rollouts, 099 `claude/config-compliance` baselines, outcomes and exceptions, 098 `claude/config-backups` backup policies and version notes, 097 `claude/connector-key-protection` connector key storage and overlap, 096 `claude/long-history` long history, 071–073 `claude/cloudflare-access-sso` multi-tenant administration and Cloudflare Access, 074–075 automation engine, 076 client nicknames, 077 UPS monitoring, 078 external database and onboard fallback, 079 free again (scale-out cluster, rolled back before any deploy), 080 alert email over OAuth, 081 `claude/switch-port-config` port configuration jobs, 082 `claude/network-diagram` saved site diagrams, 085 `claude/site-internet-outages`, 086 `claude/speed-test`, 087 `claude/project-thread-omtj9p` one-click alert email and SMTP (085 on its branch), 088 `claude/profile-picture` profile pictures, 093 `claude/getting-started` setup guide state, 091 `claude/cisco-cbs` Cisco Business platform, 089 `claude/esxi-hosts` VMware ESXi hosts, 094 `claude/proxmox-hosts` Proxmox VE hosts, 095 `claude/hyperv-hosts` Hyper-V hosts, 090 `claude/syslog-firewall` connector syslog and trap ports, 083 and 084 `claude/site-map` site positions and WAN links, 070 `claude/project-thread-1x687q` console access expiry, 063 `claude/meraki-dashboard` Meraki platforms, 057 `codex/local-ai` lan_ai and ai_reports.task/lan_revision, 056 `claude/suspicious-clients` ai_reports.kind and suspicious_expected, 054–055 connector overhaul, 053 `claude/read-api` API tokens and webhooks, 030 `claude/issues-dashboard`, 031 and 033 `claude/syslog-logging`, 032 `claude/vxlan-evpn-wizards`, 034 `claude/switch-offboarding`, 035 `claude/meraki-orgs-sites`, 036 `claude/network-recommendations`, 037 `codex/features-next` release acknowledgement, 038 `codex/features-next` configured SSIDs, 039 `claude/unifi-api` UniFi actions, 040 `claude/sso-duo-entra` single sign-on, 041 `codex/release-candidate` fleet queue indexes, 042 `codex/release-candidate` HA coordination, 043 `claude/deployment-hardening` cluster health, 044 `claude/deployment-hardening` sample status and dashboard indexes, 045 `claude/console-in-app` console access, 046 `claude/console-over-connector` console relays, 047 `claude/save-startup-config` config saves, 048 `claude/routing-iosxe-26` device SSH key, 049 `claude/save-startup-connector` write settings, 050 `claude/scheduled-reboot` scheduled restarts and software updates, 052 `claude/cve-exposure` threat intel; 051 unused, 053 `claude/read-api` API tokens and status webhooks; 054–055 reserved for the connector overhaul, 056 and up for suspicious clients). Check with the coordinator before claiming. Check every branch before claiming the next one.

## 2027-01-01 · Claude · Real front panels for the switches of every make

- Branch `claude/watchguard-front-panel` · base `a464511` (same branch) · tip is the commit adding this entry. Sam asked on 2027-01-01 that the switches match as well, not only the firewalls.
- Fix — Switches are drawn like the real front panel on many more models: Catalyst 1000, 1300, 2960, 9200CX and 9500, Nexus 3000 and 9300, Arista, Juniper EX and QFX, Dell, Aruba, FortiSwitch and UniFi. Ports sit in the real blocks and order, and a two-unit switch has its two rows of ports.
- Fix — A switch cage with a 1G and a 10G name is drawn once, and the copper and fiber side of a combo port both show.
- API and data — None. Browser only: `panels`, `catalog` and the tokens `,` `^` `f` `c` `/` in `visuals.js`, `.face-lines` in `style.css`.
- Migrations — None. Nothing signed changed.
- Checks — `tests/switch_face.cjs` (now every model of `switch_models.js` that has a panel), `tests/centered.cjs`, `test_app.py`, `test_release_notes.py`, `test_product_name.py`; every distinct panel drawn and compared with its picture; the demo at 1376 and 390 px. `tests/browser.cjs` stops at "0 of 10 steps" on main too. Not run: the rest of the Python suite (no Python changed).
- Next — Models without a picture, listed under Limits in [switch-face.md](docs/switch-face.md#limits).
- Watch — The names UniFi and FortiGate report decide whether a panel is found; not seen on real devices.

## 2027-01-01 · Claude · Real front panels for WatchGuard, FortiGate, Palo Alto and Meraki

- Branch `claude/watchguard-front-panel` · base `cd09a1c` (same branch) · tip is the commit adding this entry. Sam asked on 2027-01-01 that all WatchGuard, FortiGate, Palo Alto and Meraki models are correct.
- Fix — WatchGuard, FortiGate, Palo Alto and Meraki MX and MS models are drawn like the real front panel: ports in their real order, rows and groups, SFP ports as SFP, and WAN, DMZ, HA and management ports where they are on the device.
- API and data — None. Browser only: `namedPanels` and `namedFace` in `visuals.js`, `skin-blue` in `style.css`. The M x70 entries moved from `panels` to `namedPanels`.
- Migrations — None. Nothing signed changed.
- Checks — `tests/switch_face.cjs`; every model of the four makes drawn and looked at beside photos or the vendor's guide.
- Next — Switch faces of the other makes, on this branch.
- Watch — Not checked against a picture: see the list in [switch-face.md](docs/switch-face.md#firewalls-and-meraki). A chassis or a model without a panel keeps the plain face.

## 2027-01-01 · Claude · Real front panel for WatchGuard Firebox M series

- Branch `claude/watchguard-front-panel` · base `b7a6e24` (main) · tip is the commit adding this entry. Sam reported on 2027-01-01 that the port layout of the M470 was wrong.
- Fix — A WatchGuard Firebox M270, M370, M470, M570 or M670 is drawn like the real one: ports 0 to 7 in one row, and the ports of its interface module, 8 to 15, in their own slot on the right.
- API and data — None. Browser only: `panels`, `catalog` and the tokens `>` and `A+8` in `visuals.js`, `skin-red` in `style.css`.
- Migrations — None. Nothing signed changed.
- Checks — `tests/switch_face.cjs`, `tests/centered.cjs`, `test_app.py`, `test_release_notes.py`, `test_product_name.py`; the M470 opened in the demo at 1376 and 390 px. `tests/browser.cjs` stops at "of 9 steps" on main too. Not run: the rest of the Python suite (no Python changed).
- Next — Panels for the other Firebox models, when photos of them are at hand.
- Watch — SNMP does not tell a copper from an SFP eight-port module: it is drawn as copper.

## 2027-01-01 · Claude · Security update with a new look

- Branch `claude/release-0101b` · base `027be0e` (main) · tip is the commit adding this entry. Joins `claude/quarantine-network` 0f6b006 (with `claude/firewall-no-hand-steps` d964834 and `claude/managed-rotation` 3d68fbe), `claude/troubleshooting-menu` 181543e, `claude/network-types` bf0a0d9, `claude/hide-site-label` 3989edb, `claude/threat-intel-precision` 9040bc1 and `claude/obsidian-theme` fac713d. Sam asked on 2027-01-01 for one update with all of it.
- Feature — Stratum has a new default look on every page, the sign-in screen and the phone app: deep blue-black surfaces, green for status and for where you are, orange only for the main button, and simple line icons.
- Feature — Stratum has a new logo, a hexagon with an S. It is also the browser icon and the icon of the phone app.
- Feature — The earlier look and logo stay as a theme called Havron, under Appearance.
- Feature — Click Links and ports, Routing, Hardware or Unreachable at the top of Stratum Pulse to see what is wrong: the device, the port or neighbor, since when, and the message the device sent. Clicking an issue in the list shows the same.
- Feature — The top of Stratum Pulse shows only the counts.
- Feature — The menu has a Troubleshooting section with ping and traceroute, speed test, cables and optics, packet capture, call quality, syslog and traps, and the system log. These pages moved there from Operations, Network and Administration. Links to them still work.
- Feature — Stratum sets up the quarantine network of a site. One question, **Set up the quarantine network?**, under Security › Quarantine and at the end of Add firewall. Stratum adds the VLAN `stratum-quarantine-vlan`, a network in 172.16, DHCP and the policies to a FortiGate or WatchGuard Firebox, and then carries the VLAN to the switches.
- Feature — A client in the quarantine network reaches the internet and none of your networks: every private network is blocked and logged, and nothing is opened from the internet. You can still reach the client with RDP, SSH, VNC and ping from your own networks, and with ScreenConnect.
- Feature — Everything Stratum adds is named `stratum-quarantine-…` and says "Created by Stratum". Nothing that exists is changed, a failed step is taken back, and Remove takes away only Stratum's parts.
- Feature — Move to the quarantine VLAN is offered on a switch once it has the VLAN. Until then Stratum says so and offers Shut the port.
- Feature — Stratum makes an administrator account for itself on a switch and signs in with that one. It gets a new random password every 15 days. Cisco IOS, IOS XE, NX-OS, Catalyst 9800 and Cisco Business, Arista EOS, Aruba CX, Juniper and Dell OS10.
- Feature — A switch you add gets its account after the first poll, when Let Stratum make its own account is ticked. For devices already in Stratum, choose Create on all once under Configuration › Device logins. Nothing changes there by itself.
- Feature — The account and the SNMP user Stratum made on a WatchGuard Firebox now get new passwords every 15 days as well.
- Feature — The page Switch passwords is now called Device logins. It shows when each password was changed and when the next change is due. Choose 7, 15, 30, 60 or 90 days, or never.
- Feature — A change that fails leaves the working login in place. Stratum tries again, sends an alert after the second failure, and says why.
- Feature — Adding a firewall also turns on logging in its rules, so allowed traffic shows under Firewall logs: FortiGate, Palo Alto, WatchGuard, Sophos, Juniper SRX, MikroTik, OPNsense and pfSense. What the rules allow does not change, and a tick in the review leaves them alone.
- Feature — pfSense is set up completely from its administrator sign-in: the SNMP package, the SNMP user, the rule for it, logs and the entry in Stratum.
- Feature — OPNsense takes an administrator sign-in, not only an API key, and gets its firewall rule for SNMP from Stratum.
- Feature — A UniFi console at a site sends its logs to the Stratum Relay as soon as it is added.
- Feature — When device changes are turned off, a platform administrator can turn them on right in Add a firewall.
- Feature — Security › Segmentation knows more kinds of networks: DMZ, Untrusted, Transit, Applications, Databases, Storage and backup, Remote access (VPN), Industrial systems, Payment terminals, Quarantine, and Test and lab. Each has its own rules for what it should not reach, and Stratum guesses them from the name.
- Feature — Security › Threat intelligence shows under each list whether one match is a finding, needs a second list, or is context only. Platform administrators can have a finding for one wide list again under Keys and allowlist.
- Fix — Lists of one site no longer repeat the site's name on every row, such as Interfaces, Devices, Access points and Backups. Lists that hold several sites still show it.
- Fix — When a WatchGuard Firebox refuses the syslog command, Stratum asks the Firebox itself how it wants it and uses that. It also picks a free syslog server by itself and tries other ports than 514.
- Fix — A name or address that only one wide, machine-made threat list names is no longer a finding. It is noted under Security › Threat intelligence, marked "Noted only". It becomes a finding when a second list of another publisher names it too. The wide lists are HaGeZi, Phishing.Database, Phishing Army, DigitalSide, Botvrij.eu, Threatview.io, Infoblox and CIRCL OSINT.
- Fix — Lists of attackers and of addresses taken from name lists (Emerging Threats compromised hosts and block list, HaGeZi addresses) no longer raise a finding at all. A device that reaches such an address, or an attacker that reaches an open port, is noted only.
- Fix — A connection from outside to a device is a finding only when a checked list names the address, such as Spamhaus DROP.
- Fix — Lists whose entries somebody checked still raise a finding with one match: Spamhaus DROP, Feodo Tracker, SSL Blacklist, CERT Polska, URLhaus, ThreatFox, C2IntelFeeds, OpenPhish, Stratum Flare and VirusTotal.
- Fix — DNS lookups, blocked DNS lookups, decrypted traffic, incidents and the security overview follow the same rule. A client that was stopped at a name on one wide list no longer raises an alert.
- Fix — Names of Instagram, Netflix video and Google's AMP cache, which one list called phishing, no longer match and are no longer blocked.
- Changed in the join — `connector_hub.py` waits 30 minutes after a start as well (`service_accounts.started`). Check on a Firebox also misses the policies `-private` and `-internet`. A site without networks gets to name them in the prompt. The last step of Add a firewall had its sign-in line twice. New test for a Firebox with Stratum's own account. The dialog for a site-to-site VPN was squeezed into one row by three selectors of the quarantine dialog (`style.css`). `add_firewall.js` keeps the cursor where it was when the form is drawn again, which also ended the now and then failing `tests/add_firewall_app.py`. The row under Security › Quarantine › Quarantine network shows its whole text.
- API and data — See the entries below. No signed file changed.
- Migrations — 199, 200.
- Watch — Nothing here ran on a real device. An upgrade changes nothing on a switch. Fireboxes that Stratum set up get new passwords by themselves 15 days after their last change, and not in the first 30 minutes after a start. Networks that had no type may get one by guess, and with it new segmentation findings.
- Next — See the entries below.

## 2027-01-01 · Claude · More kinds of networks for the segmentation check

- Branch `claude/network-types` · base `2f6f4c64` (`claude/release-0101a`, the security update) · tip is the commit adding this entry. Asked for by sam on 2027-01-01.
- Feature — Security › Segmentation knows more kinds of networks: DMZ, Untrusted, Transit, Applications, Databases, Storage and backup, Remote access (VPN), Industrial systems, Payment terminals, Quarantine, and Test and lab. Each has its own rules for what it should not reach, and Stratum guesses them from the name.
- How — `segmentation.LIMITS` says per kind what it should not reach, `GROUPS` orders the list, `WORDS` has the guesses. The network in `quarantine_networks` is known as Quarantine. Names that said nothing before, such as "DMZ" or "Test", now count, so a site can get new findings. Kinds that existed keep their rules. A network named DMZ that has servers no longer counts as a server network for guests and cameras. See [docs/segmentation.md](docs/segmentation.md).
- API and data — `GET /segmentation` has `groups` instead of `limited`. `POST /segmentation/role` takes the new kinds. Roles that were saved stay.
- Migrations: none. Needs 199 (`quarantine_networks`) of the security update.
- Checks — Whole suite on SQLite: 4,960 passed, 45 skipped. PostgreSQL: 101 passed in `test_segmentation.py`, not the whole suite. `tests/segmentation_app.py` and `tests/menu.cjs` in Chromium. ruff, and no mypy errors in `segmentation.py`.
- Watch — The guesses were tried on made-up names only.
- Next — Nothing planned.

## 2027-01-01 · Claude · Quarantine network set up by Stratum

- Branch `claude/quarantine-network` · base `027be0e` (main), joined with `claude/firewall-no-hand-steps` d964834 (which holds `claude/managed-rotation`) · tip is the commit adding this entry. Sam asked on 2027-01-01 for a quarantine VLAN that Stratum sets up itself on the firewall and the switches, so that a quarantined client stays reachable for remote access, as one simple prompt, in the security release with the device credentials. Not to be released before Sam has seen the demo results.
- Feature — Stratum sets up the quarantine network of a site. One question, **Set up the quarantine network?**, under Security › Quarantine and at the end of Add firewall. Stratum adds the VLAN `stratum-quarantine-vlan`, a network in 172.16, DHCP and the policies to a FortiGate or WatchGuard Firebox, and then carries the VLAN to the switches.
- Feature — A client in the quarantine network reaches the internet and none of your networks: every private network is blocked and logged, and nothing is opened from the internet. You can still reach the client with RDP, SSH, VNC and ping from your own networks, and with ScreenConnect.
- Feature — Everything Stratum adds is named `stratum-quarantine-…` and says "Created by Stratum". Nothing that exists is changed, a failed step is taken back, and Remove takes away only Stratum's parts.
- Feature — Move to the quarantine VLAN is offered on a switch once it has the VLAN. Until then Stratum says so and offers Shut the port.
- How — `quarantine_network.py` (choice of VLAN from unusual numbers 601 to 873 and of a /26 in 172.16.200 to 249, plan, row, switch steps), `quarantine_network_fortigate.py`, `quarantine_network_watchguard.py`, `quarantine_network_side.py`, on `fortigate_setup.run` with `op` `qnet-read`, `qnet-apply`, `qnet-state`, `qnet-remove` (server or relay; `remote_results.Qnet`). Both makes undo by removing everything with Stratum's names and checking that nothing is left, not by replaying a list. Switches: VLAN through `switch_config.change_in`, links through `port_config` with `undo` `must` forced, one switch at a time, only a trunk's allowed list on IOS, IOS XE, NX-OS and EOS; the rest is By hand with the lines. `quarantine._methods` asks `quarantine_network.ready()`. Page `quarantine_network.js`, a row in `add_firewall.js` Done, a step `quarantine` in `setup_guide.py`.
- API and data — `GET /quarantine-network?site=`, `POST /quarantine-network/plan`, `/quarantine-network`, `/check`, `/remove`, `/switches`. Table `quarantine_networks`. Setup writes `quarantine_settings.vlan`. No signed file changed.
- Migrations — 199.
- Checks — On the joined code (with d964834), full SQLite suite: 4,912 passed, 45 skipped, 0 failed; on `027be0e` alone before the join 4,816 passed. `test_quarantine_network.py` (38) also on PostgreSQL. Browser: `tests/quarantine_network_app.py` and `tests/firewall_quarantine_app.py` pass in Chromium; `tests/add_firewall_app.py` fails 1 to 3 of its 11 tests in about half of the runs, different ones each time, and does the same on d964834 without this work (2 of 4 runs). Ruff and `node --check` pass. In `quarantine_lab.py` a failure of four kinds (refused, lost before, lost after, dead) at every single write of both makes leaves the firewall exactly as it was; a Firebox port with a network is never made a VLAN port; an upgrade and open pages send nothing to any device. Not tested: a Firebox through the API with Stratum's own account (`watchguard_setup.account`), only the module with a sign-in.
- Watch — Nothing ran on a real device. The simulated firewalls follow the FortiOS REST API and the Fireware CLI reference 12.12; what `show` prints on a real Firebox was not seen, so `quarantine_network_watchguard.shown` and `fit` are a guess until the first run. Sam chose on 2027-01-01 01:23 UTC: the quarantine VLAN is open to the internet and blocked from every private network (`side.PRIVATE`), which replaced the ScreenConnect-only rule. Two clients in the VLAN reach each other through the switches. On a Firebox the block of private networks relies on auto-order placing it above the internet policy. A FortiGate added by Stratum has a read-only profile for policies, so the prompt asks for an administrator once.
- Next — First real run on Sam's word only: his Firebox M470 on a free port of the type VLAN, with a spare switch. Then: a scheduled check, isolating quarantined ports from each other, more firewall makes, Wi-Fi.

## 2027-01-01 · Claude · Stratum's own accounts on devices, with a new password every 15 days

- Branch `claude/managed-rotation` · base `027be0e` (main) · tip is the commit adding this entry. Sam asked that Stratum signs in once, makes a service account and changes its password every 15 days or so, on every make that has no persistent API connection, and that credentials stay on the server.
- Feature — Stratum makes an administrator account for itself on a switch and signs in with that one. It gets a new random password every 15 days. Cisco IOS, IOS XE, NX-OS, Catalyst 9800 and Cisco Business, Arista EOS, Aruba CX, Juniper and Dell OS10.
- Feature — A switch you add gets its account after the first poll, when Let Stratum make its own account is ticked. For devices already in Stratum, choose Create on all once under Configuration › Device logins. Nothing changes there by itself.
- Feature — The account and the SNMP user Stratum made on a WatchGuard Firebox now get new passwords every 15 days as well.
- Feature — The page Switch passwords is now called Device logins. It shows when each password was changed and when the next change is due. Choose 7, 15, 30, 60 or 90 days, or never.
- Feature — A change that fails leaves the working login in place. Stratum tries again, sends an alert after the second failure, and says why.
- How — `service_accounts.py` decides, `credential_rotation.py` carries it out with `service=1`, `drivers._account_job` adds an account, proves it, saves, and only then removes the earlier one. So no password in use is ever changed on a switch. `connection_checks.run_own` runs a job nobody is signed in for; `watchguard_setup.scheduled` uses it. `watchguard_setup.account` gives Stratum's account on a Firebox to another job. No scheduled change starts in the first 30 minutes after the server or worker starts (`service_accounts.quiet`), because `stratumctl` can still restore the database from before an upgrade. An account that was refused is tried again before another is made (`credential_rotation._locked`).
- API and data — `GET` and `POST /service-accounts`, `POST /service-accounts/interval`, `own_account` in `POST /devices` (off when left out), `every`, `next` and `problem` in `GET /devices/{id}/managed-passwords`, device write `service_accounts` (on by default). Rules `typed_login` and `service_account_failing`. No signed file changed.
- Migrations — 200: `service_accounts`, `service_account_rules`, `credential_rotations.service`. Fireboxes Stratum set up are due 15 days after their last change.
- Checks — Full SQLite suite in four parts after the last edit: 4,847 passed, 45 skipped, 1 failed: `test_network.py::test_scoped_terminal` read the audit log before the terminal had closed; alone it passed 3 of 3 times. PostgreSQL 16: `test_service_accounts.py`, `test_credential_rotation.py`, `test_watchguard_setup.py` after the last edit, `test_recommendations.py` before it. Chromium: `tests/service_accounts_app.py` (also at 390 px), `watchguard_setup_app.py`, `add_firewall_app.py`. All devices simulated. Not run: Docker images.
- Watch — Nothing ran on a real device. The M470 refused a change of an existing account: a second form of the command is tried, and if it is refused too the page and an alert say so and only the SNMP passwords change. On IOS and IOS XE, `archive` with `log config` and without `hidekeys` writes typed passwords to the switch's own log. Junos and OS10 wait until their SSH key is confirmed.
- Next — Try one spare switch of each make. SONiC, ArubaOS-Switch, ArubaOS 8, ESXi and Hyper-V keep the typed login.

## 2027-01-01 · Claude · Add a firewall leaves nothing to do by hand

- Branch `claude/firewall-no-hand-steps` · base `027be0e` (main) · tip is the commit adding this entry. Sam asked that Stratum does everything after "Add a device" and the sign-in, and to push to main as one release with the service accounts.
- Feature — Adding a firewall also turns on logging in its rules, so allowed traffic shows under Firewall logs: FortiGate, Palo Alto, WatchGuard, Sophos, Juniper SRX, MikroTik, OPNsense and pfSense. What the rules allow does not change, and a tick in the review leaves them alone.
- Feature — pfSense is set up completely from its administrator sign-in: the SNMP package, the SNMP user, the rule for it, logs and the entry in Stratum.
- Feature — OPNsense takes an administrator sign-in, not only an API key, and gets its firewall rule for SNMP from Stratum.
- Feature — A UniFi console at a site sends its logs to the Stratum Relay as soon as it is added.
- Feature — When device changes are turned off, a platform administrator can turn them on right in Add a firewall.
- Fix — When a WatchGuard Firebox refuses the syslog command, Stratum asks the Firebox itself how it wants it and uses that. It also picks a free syslog server by itself and tries other ports than 514.
- API and data — `firewall-setup/check` takes `login` (OPNsense administrator), `firewall-setup` and `watchguard-setup` take `traffic` (default true). New `POST /devices/{uid}/unifi-logs`. New module `unifi_logs.py`, task `unifilogs-apply`. Setups have a line `traffic`, written last and never a reason to take the rest back. Migrations: none. No signed file changed.
- Checks — Full SQLite suite in six parts: 4,805 passed, 43 skipped, 0 failed. Joined with `claude/managed-rotation` 3aed1c7: 4,868 passed, 45 skipped, 0 failed. In Chromium: `tests/add_firewall_app.py` 11, `tests/watchguard_setup_app.py` 3 and `tests/service_accounts_app.py` passed; two tests of `tests/meraki_app.py` fail the same way on main `027be0e`. Ruff and `node --check` pass. Not run: PostgreSQL (no SQL changed but one SELECT), Docker images.
- Watch — Nothing here ran on a real firewall. pfSense runs fixed PHP scripts on its Command Prompt page; the scripts ran in PHP against stand-ins for pfSense's functions, not on pfSense. UniFi's `rsyslogd` setting is not documented by Ubiquiti. Still with a person: turning on the API of a Sophos, the SNMP rule and connection logs of a Check Point (its management server), Firepower, SonicWall and Barracuda, old-style rules of OPNsense, and comparing the certificate or SSH key.
- Next — Sam's M470 (Fireware 12.12.6): read the last step for what the Firebox says about syslog. Then SonicWall, when its CLI reference can be read.

## 2027-01-01 · Claude · A new default look and logo, and the earlier one as Havron

- Branch `claude/obsidian-theme` · base `181543e` (`claude/troubleshooting-menu` on main `027be0e`) · tip is the commit adding this entry. Asked for by Sam on 2027-01-01, to go out in the same release as the other work of that night. Not merged.
- Feature — Stratum has a new default look on every page, the sign-in screen and the phone app: deep blue-black surfaces, green for status and for where you are, orange only for the main button, and simple line icons.
- Feature — Stratum has a new logo, a hexagon with an S. It is also the browser icon and the icon of the phone app.
- Feature — The earlier look and logo stay as a theme called Havron, under Appearance.
- How — The theme id `stratum` is now the new look, so whoever had the earlier default gets it. `havron` has the earlier palette. Every rule of the new look sits at the end of `appearance.css` under `[data-theme="stratum"]`; the other themes change only in the logo. The logo is `stratum.svg` (new, in the Dockerfile and `.dockerignore`); `stratum.png` stays for Havron. `objectIcon` in `app.js` carries an outline beside the art, `layoutNavigation` moves the account to the top bar in the new look. The overview shows the share online and of ports in use, from figures it already had.
- API and data — `GET /stratum.svg`. Migrations: none. No signed file changed.
- Checks — The SQLite suite in two overlapping runs: the first stopped by its time limit at 67 % without a failure, the second ran the later half, 2,300 passed, 17 skipped. `tests/menu.cjs`, `noc.cjs`, `motion.cjs`, `centered.cjs`, `open_menus.cjs`, `fleet.cjs`, `switch_face.cjs` and `tests/phone_app.py` pass. Of the 36 other browser tests in `tests/*_app.py`, 33 pass; two in `meraki_app.py` and one in `intake_app.py` fail the same way without this change. `browser.cjs` stops at Add administrator, as before; its demo part, run from there on, differs from the base in no failure. All demo pages and dialogs looked at in screenshots, and the administrator pages those tests open. Not run: PostgreSQL (no SQL changed), Docker images.
- Watch — People who chose another theme keep it. A phone that has the app installed may show the earlier icon until it is installed again. The relay's own page and the Windows installers hold no new logo: they are in signed packages.
- Next — Put the new logo in the signed packages at their next build. Bring `tests/browser.cjs` up to date from Add administrator on.

## 2027-01-01 · Claude · A Troubleshooting section in the menu

- Branch `claude/troubleshooting-menu` · base `027be0e` (main) · tip is the commit adding this entry. Asked for by Sam on 2027-01-01. Not merged.
- Feature — The menu has a Troubleshooting section with ping and traceroute, speed test, cables and optics, packet capture, call quality, syslog and traps, and the system log. These pages moved there from Operations, Network and Administration. Links to them still work.
- How — Seven buttons moved in `index.html` into `data-more="troubleshooting"`. Page ids, rights and pages are unchanged. Texts that name the way to a page say Troubleshooting now, in the console, the guides and comments.
- API and data: none. Migrations: none.
- Checks — `tests/menu.cjs`, `tests/tenancy.cjs`, and pytest `test_app.py test_deploy.py test_release_notes.py test_call_quality.py test_history.py`, `outer_build.py check`. Whole suite not run: Python changes are only texts.
- Watch — Security pages stay in Security, firewall logs included: Sam asked to leave that section as it is.
- Next — Merge after the security update.

## 2027-01-01 · Claude · Pulse opens its errors, and no site name on every row

- Branch `claude/hide-site-label` · base `027be0e` (main) · tip is the commit adding this entry. Sam asked for both with screenshots on 2027-01-01.
- Feature — Click Links and ports, Routing, Hardware or Unreachable at the top of Stratum Pulse to see what is wrong: the device, the port or neighbor, since when, and the message the device sent. Clicking an issue in the list shows the same.
- Feature — The top of Stratum Pulse shows only the counts.
- Fix — Lists of one site no longer repeat the site's name on every row, such as Interfaces, Devices, Access points and Backups. Lists that hold several sites still show it.
- How — `severalSites()` in `app.js` says whether rows need a site: use it in new lists. `issues.said` finds the syslog messages and traps of the device about the subject of an issue, from ten minutes before it opened.
- API and data — `GET /issues/{uid}` also answers `messages` (at most five; viewers see user names masked). Migrations: none. No signed file changed.
- Checks — Full SQLite suite: 4,780 passed, 43 skipped, 0 failed. 17 browser tests in Chromium passed, `tests/pulse.cjs` is new. Merges into `claude/release-0101a` 2f6f4c6 without a conflict, and `tests/pulse.cjs` passes there. Not run: PostgreSQL, Docker images.
- Watch — An issue that only polling saw has no message from the device, and the window says so.
- Next — Release to main after the security update.

## 2027-01-01 · Claude · Fewer false alarms from threat intelligence

- Branch `claude/threat-intel-precision` · base `027be0e` (main) · tip is the commit adding this entry. Sam wrote on 2027-01-01 that threat intelligence raised a bunch of false positives. No example had arrived yet, so the rule was measured against the real lists.
- Fix — A name or address that only one wide, machine-made threat list names is no longer a finding. It is noted under Security › Threat intelligence, marked "Noted only". It becomes a finding when a second list of another publisher names it too. The wide lists are HaGeZi, Phishing.Database, Phishing Army, DigitalSide, Botvrij.eu, Threatview.io, Infoblox and CIRCL OSINT.
- Fix — Lists of attackers and of addresses taken from name lists (Emerging Threats compromised hosts and block list, HaGeZi addresses) no longer raise a finding at all. A device that reaches such an address, or an attacker that reaches an open port, is noted only.
- Fix — A connection from outside to a device is a finding only when a checked list names the address, such as Spamhaus DROP.
- Fix — Lists whose entries somebody checked still raise a finding with one match: Spamhaus DROP, Feodo Tracker, SSL Blacklist, CERT Polska, URLhaus, ThreatFox, C2IntelFeeds, OpenPhish, Stratum Flare and VirusTotal.
- Fix — DNS lookups, blocked DNS lookups, decrypted traffic, incidents and the security overview follow the same rule. A client that was stopped at a name on one wide list no longer raises an alert.
- Fix — Names of Instagram, Netflix video and Google's AMP cache, which one list called phishing, no longer match and are no longer blocked.
- Feature — Security › Threat intelligence shows under each list whether one match is a finding, needs a second list, or is context only. Platform administrators can have a finding for one wide list again under Keys and allowlist.
- How — `threat_sources.proof(feed)` gives `alone`, `second` or `context`; `threat_feeds.alerting(hits, inbound=False)` is the one place that decides, and `scan`, `seen`, `summary`, `incident_events`, `dns_lookups._severity` (so also `dns_blocking`) and `decrypted._threats` ask it. Severities did not change, so `firewall_feeds._feeds` and `flare_known.lists` choose the same lists as before. `threat_feeds.RULES` is part of `dns_lookups.revision`, so stored DNS findings are graded again within a minute of the upgrade. `SHARED` got eight names.
- Measured on 2027-01-01 with the 12 lists this machine reaches (1.65 million entries): 1,549,552 names could raise a finding alone, 1,517,618 of them on one wide list only, and 31,912 still can (two lists). 66,426 addresses could, none can: no checked address list is reachable from here. 2,701 HaGeZi names and 309 Phishing.Database names were among the million most used sites. A wider guard was tried and dropped: the names of these lists that are among the million most visited sites are mostly betting and piracy sites, and the names under well-known sites are mostly real phishing on hosting platforms.
- API and data — `GET /threat-intel` adds `proof` per list and `single`. `GET /threat-intel/seen` adds `finding` per match, sorts findings first, and `strong` counts findings. `describe` adds `proof`. `POST /threat-intel/settings` takes `single`, kept in the saved state and written to the audit log. Migrations: none. No signed file changed.
- Checks — Full suite on SQLite in four parts: 4,781 passed, 43 skipped, 0 failed; `test_connector_updates.py` had one error while its temporary folder was removed with four parts running at once, and passed alone. After the last edits `test_threat_feeds.py`, `test_dns_lookups.py`, `test_dns_blocking.py`, `test_decrypted.py`, `test_security_alerts.py`, `test_app.py`, `test_deploy.py`, `test_release_notes.py`, `test_handoff.py` and `test_connector_updates.py`: 175 passed, 2 skipped. On PostgreSQL 16 `test_threat_feeds.py`, `test_dns_lookups.py` and `test_dns_blocking.py`: 44 passed. `ruff check .` and `node --check threat_feeds.js` pass; mypy has no error in `threat_feeds.py` and `threat_sources.py`. The page looked at in Chrome at 1440 pixels on a local server with the real lists of 2026-12-26. New in `test_threat_feeds.py`: every checked list alerts alone, every list of high weight or of botnet servers is a checked one, and on real tables a CERT Polska name, a Feodo address and a name on two wide lists still raise findings and incidents while three weak matches are noted only. Not run: the whole suite on PostgreSQL (no SQL changed but one `AND severity<>'low'`), Docker images, a real firewall, real client traffic.
- Watch — Nothing that blocks changes by itself, with one exception: the eight names above leave the lists firewalls and DNS blocking read at the next refresh. Automatic quarantine acted only on lists of botnet servers and malware, which all still alert alone. Fewer clients are proposed for quarantine, because fewer have findings. Without the free abuse.ch key few lists alert alone: Spamhaus DROP, Feodo, SSL Blacklist and CERT Polska. A malware name that only HaGeZi lists is now noted, not raised. The rule was not compared with a real false alarm of Sam's.
- Next — Compare with the examples Sam sends. Get the abuse.ch key. For the blocking lists, find a list of much-used names whose terms allow commercial use (Cisco Umbrella's terms were not read). Consider a finding when a client returns to a name on one wide list for days.

## 2026-12-31 · Claude · Less text in the console

- Branch `claude/less-wordy-gui` · base `a223469` (main) · tip is the commit adding this entry. Sam asked to clean up the GUI and its wordiness.
- Feature — The console says things in fewer words. Introductions, hints, empty pages, dialogs and messages are about half as long, and some that only repeated the page are gone.
- Feature — Findings under Suspicious clients, Exposure scan and Intrusion detection are shorter: what it can be, and what to do.
- How — Wording only, about 2,000 texts in the root `.js` files, `index.html` and the messages of `suspicious.py`, `site_scan_findings.py`, `intrusion_words.py`, `intrusion.py`, `segmentation.py` and `port_config.py`; `demo.js` has the same sentences. Kept: what a review confirms, erased disks, device changes, undo and lost contact. Not shortened: `commands.js`, `mobile.html`, the vendor setup steps, most other server messages.
- API and data — none. Migrations: none. No signed file changed.
- Checks — Full SQLite suite: 4,779 passed, 43 skipped, 0 failed. 33 browser tests passed in Chromium, 4 did not (see Watch). Ruff and `node --check` pass; mypy gives the same 536 errors with and without this change. About 90 demo pages looked at in screenshots. Not run: PostgreSQL (no SQL changed), Docker images.
- Watch — `tests/browser.cjs`, `tests/intake_app.py`, `tests/lookalikes_app.py` and `tests/meraki_app.py` fail at the same steps on `a223469` without this change: their steps are older than the pages. `browser.cjs` got one step further here and now stops at Add administrator, so its later steps did not check this wording.
- Next — Bring those four browser tests up to date. New texts: one short sentence, and none that repeats the heading.

## 2026-12-31 · Claude · Combined release: subnets on the site, a five-minute device alert

- Branch `claude/release-1231b` · base `f2f45f6` (main) · tip is the commit adding this entry. Joins `claude/site-subnets` 2308fb9, `claude/offline-alert-delay` 55074ea and `claude/relay-install-quiet` 46c0f35. Sam chose on 2026-12-31 to release the first two together.
- Feature — The subnets of a site are entered on the site itself. An organization administrator does it with Add site, Edit site or in the Stratum Relays window, without a platform administrator adding them to the organization first. A subnet the organization does not have works through the Stratum Relay of that site.
- Feature — A site administrator can change the subnets of the site under Site settings, Edit subnets.
- Feature — The alert rule for a device that is down now sends its alert after 5 minutes without an answer. A device that answers again sooner sends nothing, and the recovery is still sent at once.
- Fix — The installer of a Stratum Relay now says before it loads that the screen can stand still for several minutes, and shows "STRATUM RELAY - checking" and "INSTALLING. Leave it on." once it runs. Download the ISO again to get it.
- API and data — See the entries below. No signed file changed.
- Migrations — none.
- Watch — A relay-only subnet was not tried on a real relay.
- Next — See the entries below.

## 2026-12-31 · Claude · WatchGuard setup: fixes from the first real Firebox

- Branch `claude/watchguard-m470` · base `5eef76c` (main) · tip is the commit adding this entry. Sam's M470 with Fireware 12.12.6 refused two commands. Sam asked for a service account, no change to an admin password, and to push to main.
- Fix — Adding a WatchGuard Firebox always makes a new service account for Stratum and never changes an account that is already there. If `stratum` is taken, it makes `stratum-2`.
- Fix — A WatchGuard Firebox that refuses the syslog command is added anyway, and the last step says what to enter on the Firebox.
- Fix — When a WatchGuard Firebox refuses a change, Stratum shows the Firebox's own reason, names what it could not take back, and makes its account last, so a failed setup leaves none behind.
- API and data — `watchguard-apply` answers the account's name in `kept`, which stays on the server. `firewall_accounts.secret` holds that name. The error line of the Firebox is shown to the administrator, cut to 120 characters and without passwords; it is not logged. Migrations: none. No signed file changed.
- Checks — Full suite on SQLite in four parts: 4,765 passed, 43 skipped, 0 failed. `tests/watchguard_setup_app.py` in Chromium. Not run: PostgreSQL (no SQL changed), Docker images. The fixed setup has not run on the M470 yet.
- Watch — Why the M470 refused `log-setting syslog-server 1 enable <ip>` is not known: two other forms are tried after it. `device-mgmt-user` for an existing account was refused too, so a password change of the service account may not work there.
- Next — Read the reason the M470 gives now.

## 2026-12-31 · Claude · Subnets are entered on the site, without the organization first

- Branch `claude/site-subnets` · base `5eef76c` (main) · tip is the commit adding this entry. Sam asked for it on 2026-12-31, for site administrators too.
- Feature — The subnets of a site are entered on the site and nowhere else. An organization administrator does it with Add site, where the subnets now stand on the form itself, Edit site or in the Stratum Relays window, without a platform administrator adding them to the organization first.
- Feature — A site administrator can change the subnets of the site under Site settings, Edit subnets.
- How — `tenancy.relay_only`: site networks outside the organization's work through the relay of that site only, never from this server, and are not added to the organization or `/state/management-networks`. `tenancy.reach` is what a relay may be asked to contact, `within` and `reachable` are the checks per address: use them instead of comparing with `organizations.networks`. `connectors.back_to_worker` refuses while devices are in such a network.
- How — Organizations are compared with each other's site networks as well (`held_elsewhere`), in both directions. Not given to other administrators: public ranges (Flare spares the networks of all sites) and ranges larger than /16.
- API and data — `POST /sites?original=` accepts `networks` from an administrator of that site; other fields must be unchanged. Migrations: none. No signed file changed.
- Checks — Full SQLite suite: 4,754 passed, 16 failed because two test files gave a site networks its organization did not have; corrected and passed. PostgreSQL: `test_site_subnets.py`, connector setup, connectors, tenant isolation and firewall logs. `tests/site_subnets.cjs` in Chromium. Not run against a real relay.
- Next — Release to main when Sam says so.
- Watch — A relay-only range that another customer uses is still refused, because one collector pool holds each address once. An administrator who tries ranges can learn that one is in use, not by whom; refusals are logged as `auth.permission.denied`.

## 2026-12-31 · Claude · A device alert waits for five minutes of downtime

- Branch `claude/offline-alert-delay` · base `5eef76c` (main) · tip is the commit adding this entry.
- Feature — The alert rule for a device that is down now sends its alert after 5 minutes without an answer. A device that answers again sooner sends nothing, and the recovery is still sent at once.
- How — `alerts._down_long_enough`: the rule's snapshot keeps when a device was first seen down (`~~<device>`) and when the rule was last looked at (`~~`). After a pause of more than two minutes, such as an upgrade, the 5 minutes start again. Maintenance windows note a device as muted after the same 5 minutes.
- API and data — none. The rule is called "Device down for 5 minutes" on the Alerts page. No signed file changed.
- Migrations — none.
- Checks — `test_alerts.py` runs the rule on a made-up clock: short blips, five minutes, an overdue poll, a pause of the server, a maintenance window, a removed device. `test_alert_channels.py`, `test_mobile.py`, `test_offline.py` set the wait to 0. See the commit's thread for the full run.
- Watch — One poll without an answer still marks a device "Poll error" in the console, opens an issue and can start an incident until the next poll about two minutes later (`drivers.observe` has 25 seconds and no second try). The incident rule, automations and status webhooks do not wait. Only the device rule changed.

## 2026-12-30 · Claude · The relay installer says that a still screen is normal

- Branch `claude/relay-install-quiet` · base `5eef76c` (main) · tip is the commit adding this entry.
- Fix — The installer of a Stratum Relay now says before it loads that the screen can stand still for several minutes, and shows "STRATUM RELAY - checking" and "INSTALLING. Leave it on." once it runs. The Add a Stratum Relay screen and the guide say how long the install takes. Download the ISO again to get it.
- How — `box-grub.cfg`, `box-grub-virtual.cfg`: two more `echo` lines before each `linux`. `box-user-data.yaml`: a first early command prints the "checking" line, and the check command prints "INSTALLING" when both checks pass (its failure cannot start the "NOT INSTALLED" branch). `index.html`, `docs/connector-box.md`: the hint. No signed file.
- API and data — none. Migrations: none.
- Checks — `test_box_image.py`, `test_box.py`. The check command run with stand-in scripts: pass, each failure, and a screen that cannot be written. An ISO built from this tree in QEMU: the menu's lines were seen, and the "NOT INSTALLED" message still appears.
- Watch — Seen on a first real mini PC (an Intel Atom from 2016): Ubuntu's own start from the stick stood still for minutes and looked frozen. Nothing in the ISO's free files runs during that part, so there is no moving sign of life yet; that needs a file added to the image recipe. The "checking" and "INSTALLING" lines were not seen on a screen in QEMU, because the test ISO has no server address and its check fails at once. "20 to 40 minutes" is an estimate, not measured on real hardware.

## 2026-12-30 · Claude · The relay installer has a way past a black screen

- Branch `claude/relay-screen-black` · base `1617bbf` (main) · tip is the commit adding this entry.
- Fix — The start menu of the Stratum Relay and VRelay installers has "Black screen? Install with basic graphics" for computers whose screen goes black after Enter, and says "Loading the installer" while it reads the stick. Download the ISO again to get it.
- Fix — When the installer of a Stratum Relay stops before it changes anything, for example on a computer without a security chip, its reason now stands in the middle of the screen under the heading "STRATUM RELAY - NOT INSTALLED". It was two small lines in the corner, which looked like a black screen.
- How — `box-user-data.yaml`: the last early command switches to the first console and prints heading and reason folded to 64 columns with a margin. Not a signed file either.
- How — `box-grub.cfg`, `box-grub-virtual.cfg`: twin entries with `nomodeset` after `---` (the installer keeps words after `---` on the installed system, so the relay's own screen works too) and `gfxpayload=text`; an `echo` before each `linux`. Not a signed file: the server puts the menu into the ISO during the download.
- API and data — none. Migrations: none.
- Checks — `test_box_image.py` (menu entries, title length). An ISO built from this tree started in QEMU with Secure Boot: menu shown, "Loading" line shown, the basic graphics entry reached the installer's checks, and the new message was seen on its screen.
- Watch — Reported from one real mini PC (black screen, stick written with Rufus); the cause is not confirmed, so this is a way around the most common one, not a proven fix. A menu that the screen never shows still waits for Enter forever, by design. The words after `---` reaching the installed system is the installer's documented behaviour and was not run to the end here.

## 2026-12-30 · Claude · Combined release: LAGs on Cisco Business, spanning tree on Junos

- Branch `claude/release-1230d` · base `cd4bba5` · tip is the commit adding this entry. Joins `claude/switch-junos-stp` 2067f0c (PR 68), which holds `claude/switch-vendor-gaps` fa68829 (PR 67), and `claude/relay-just-claimed` 67b7446.
- Feature — The spanning tree priority of a Juniper switch can be set from Configure, for RSTP and MSTP.
- Feature — Link aggregation on Cisco Business 250 and 350 switches can be set from Configure: the ports of a port-channel, with LACP or always on, its VLANs and its description.
- Fix — A Stratum Relay that was just claimed no longer says that it is too old and must be reinstalled before it has connected for the first time.
- API and data — none. No signed file changed.
- Migrations — none.
- Watch — Not tried on real switches.
- Next — See the entries below.

## 2026-12-30 · Claude · A relay that was just claimed is not called old

- Branch `claude/relay-just-claimed` · base `cd4bba5` (main) · tip is the commit adding this entry.
- Fix — A Stratum Relay that was just claimed and has not connected yet no longer shows "predates automatic updates. Reinstall it once" and "Certificate does not rotate". Those lines appear only for a relay that has connected.
- How — `app.js`, the relay rows of the Stratum Relays window: `unseen` (no `last_seen`, no `version`) leaves the version and rotation lines out. Browser only.
- API and data — none. Migrations: none.
- Checks — `node --check app.js`, `tests/connector_stock.cjs` passes. Seen in a test install of the virtual installer right after its claim code was entered.
- Watch — Not looked at in a browser after the change: the test server ran an image without it.

## 2026-12-30 · Claude · Combined release: site-to-site VPN and the VXLAN fabric

- Branch `claude/release-1230c` · base `bcf22b3` · tip is the commit adding this entry. Joins `claude/site-to-site-vpn` 8c292a9 and `claude/vxlan-fabric` 546c8e3. Sam asked on 2026-12-30 for every finished feature in today's release.
- Feature — Network › VPN tunnels has Connect two firewalls: choose them, see what Stratum will add to each, and it builds an IPsec tunnel with its routes and rules, then checks that it is up. For FortiGate, Palo Alto, Cisco ASA, Juniper SRX, MikroTik, WatchGuard, OPNsense, Sophos and Cisco Meraki MX, each with each. Two Meraki MX stay with Meraki's Auto VPN.
- Feature — When the other firewall is another make or not yours, Stratum builds its own end and shows what to enter on the other, with a key it makes.
- Feature — If one firewall fails, Stratum takes the tunnel back on both. A tunnel it built is removed with one click. A WatchGuard Firebox end can only be disabled, and the review says so before anything is built.
- Feature — Where Stratum may only read a firewall, it asks for an administrator's sign-in for the tunnel and does not store it.
- Feature — Advanced in Connect two firewalls: which network of one site reaches which of the other, allowed ports, encryption, how often the keys are renewed, and a pre-shared key of your own.
- Feature — Network › VXLAN fabric shows the Nexus switches that carry networks between each other over BGP EVPN: tunnels, neighbors, networks, tenants, and which switch has what.
- Feature — Stratum compares the switches of a VXLAN fabric and says which one stands apart, such as another gateway or a missing tunnel, with what to do. These are issues, so alerts work for them.
- Feature — An administrator adds and removes networks and tenants of a VXLAN fabric on several Nexus switches at once. The review shows every line, each switch holds an undo, and a switch that refuses goes back to what it had.
- API and data — See the entries below. No signed file changed. Every relay takes one update.
- Migrations — 197 (`site_vpns`), 198 (`fabric_state`).
- Watch — Not tried on a real firewall or a real Nexus.
- Next — Try a tunnel between two spare firewalls, and a network on a lab pair of Nexus switches.

## 2026-12-30 · Claude · Site-to-site VPN: a choice of encryption under Advanced

- Branch `claude/site-to-site-vpn` · base `955c659` (`claude/easy-firewall-setup`) · tip is the commit adding this entry. Sam: an "advanced" button "that lets you do all the advanced things that one would need to do over a VPN".
- Feature — Advanced in Connect two firewalls offers AES-128 or AES-256 with SHA-256, SHA-384 or SHA-512. Stratum says which firewall does not take a choice before anything is built.
- How — `Advanced.cipher` (128, 256) and `Advanced.hash` (256, 384, 512), in the task as `cipher` and `hash`; a make reads `site_vpn_side.suite(task)` (256 and 256 for a task without them) and `crypto(task)` for the review. A make narrows with `CIPHERS` and `HASHES`, and `_routed` refuses the rest by the firewall's name. FortiGate `aes128-sha384`; PAN-OS `aes-128-cbc`, `sha384`; WatchGuard `aes128 SHA2-384` and `encryp-key-length 16`; Sophos `AES128`, `SHA2_384`; OPNsense `aes128-sha512-modp2048` (no SHA-384 in its list); MikroTik `aes-128`, `sha512` (a proposal has no SHA-384); Meraki `aes128` (only `sha256`). ASA and SRX: 256 and 256 only.
- API and data — `advanced.cipher`, `advanced.hash`; `GET /site-vpn` tunnels carry `cipher` and `hash`. No migration.
- Checks — `test_site_vpn.py`, `test_site_vpn_shells.py`, `tests/site_vpn_app.py` in Chromium.
- Watch — Values from Fortinet's Ansible modules, pan-os-python, WatchGuard's CLI reference 12.12, Sophos's API help, OPNsense's `IPsecProposalField.php`, MikroTik's CLI reference and Meraki's OpenAPI document; not tried on a real firewall. ASA and SRX wait for Cisco's and Juniper's own references (only forum posts and Junos 12 pages were reachable). An old OPNsense release may not list every proposal and then refuses the connection, with nothing built. A relay from before this commit writes its own review with AES-256 and SHA-256, which is not the one that was approved, so it refuses and builds nothing until it has updated itself. No AES-GCM. The timing of dead peer detection cannot be chosen.
- Next — ASA and SRX values from the vendors' references. AES-GCM. UniFi.

## 2026-12-30 · Claude · Site-to-site VPN: allowed ports under Advanced

- Branch `claude/site-to-site-vpn` · base `955c659` (`claude/easy-firewall-setup`) · tip is the commit adding this entry. Sam: an "advanced" button "that lets you do all the advanced things that one would need to do over a VPN".
- Feature — Advanced in Connect two firewalls takes allowed ports, like tcp/443 and udp/5060-5061. Only those pass through the tunnel then. FortiGate, Palo Alto, Sophos and Juniper SRX firewalls hold them, and one of them at either end is enough.
- How — `Advanced.ports` (up to 12 of `tcp|udp/low[-high]`); `_routed` answers a third value, which sides hold ports (`PORTS = True` on the make), and refuses when none does; `_tasks` gives `task["ports"] = {"tcp": [...], "udp": [...]}` to those sides and `None` to the others. `site_vpn_side.ports` and `traffic` (the words of the review). FortiGate: `cmdb/firewall.service/custom` `{name}-ports` with `tcp-portrange` and `udp-portrange`. PAN-OS: `{name}-tcp` and `{name}-udp` under the vsys `service`. SRX: `applications application {name}` with one term for each port. Sophos: `Services` `{name}_ports`, type `TCPorUDP`. Each is removed after the rules that name it.
- API and data — `advanced.ports` on `POST /site-vpn/plan` and `POST /site-vpn`. `GET /site-vpn` tunnels carry `ports` (as entered, sorted) or null. No migration.
- Checks — `test_site_vpn.py`, `test_site_vpn_shells.py` on the simulators (which refuse a rule that names a service that is not there), `tests/site_vpn_app.py` in Chromium (screenshot 25).
- Watch — Written from Fortinet's and Sophos's Ansible modules, pan-os-python, Sophos's API help 21.0 and Juniper's "Security Policy Applications" page; not tried on a real firewall. ASA, MikroTik, WatchGuard, OPNsense and Meraki hold no ports: their part of the tunnel has no rule of Stratum's that could (ASA and MikroTik pass tunnel traffic by default, Meraki's site-to-site rules are for the whole organization). A relay from before this commit writes its own review with all traffic, which is not the one that was approved, so it refuses and builds nothing until it has updated itself.
- Next — A choice of encryption, make by make. UniFi.

## 2026-12-30 · Claude · Site-to-site VPN: Advanced, and changing a built tunnel

- Branch `claude/site-to-site-vpn` · base `955c659` (`claude/easy-firewall-setup`) · tip is the commit adding this entry. Sam: choose which networks can communicate, in the wizard, and an "advanced" button.
- Feature — Connect two firewalls has an Advanced button: which network of one site reaches which of the other, how often the keys are renewed, the key exchange group, and a pre-shared key of your own.
- Feature — Change it on a built tunnel takes the tunnel away and opens the steps again with what it had.
- Fix — Between two different makes the second firewall got each pair of networks the wrong way round, so its selectors named the other site's network as its own. Each end now has its own network first.
- How — `site_vpn.Advanced` on `Plan` (`pairs`, `dh`, `life`, `key`); `_chosen` turns pairs into the selectors of both ends and switches the routed 0/0 off; `_routed` refuses a group a make does not offer and pairs between two `MESH` makes (Sophos, Meraki). Every make reads `site_vpn_side.life(task)` (hours; 8 and 1 for tasks from before). `_view` answers `dh`, `life`, `pairs`. `site_vpn.js`: `advanced()`, `tuned()`, `rebuild()`, `redo()`.
- API and data — `POST /site-vpn/plan` and `POST /site-vpn` take `advanced`; the plan answers `advanced` (sentences). `GET /site-vpn` tunnels carry `dh`, `life`, `pairs`. A task has `life`. No migration.
- Checks — `test_site_vpn.py` 50, `test_site_vpn_shells.py` 84, `test_site_vpn_meraki.py` 9, `tests/site_vpn_app.py` 8 in Chromium (screenshots 21 to 24).
- Watch — A relay from before this commit ignores `life` and builds with 8 and 1 hours. Whether a Sophos Firewall or an MX accepts a peer that narrows its selectors is not tried. Ports and services are not in Advanced: each make has its own rule objects.
- Next — Ports per pair on the makes with documented rule objects. UniFi.

## 2026-12-30 · Claude · Site-to-site VPN from a Meraki MX to other makes

- Branch `claude/site-to-site-vpn` · base `955c659` (`claude/easy-firewall-setup`) · tip is the commit adding this entry. Sam: "everything except for meraki to meraki".
- Feature — Connect two firewalls builds the tunnel from a Cisco Meraki MX to a firewall of any other make Stratum builds on. Two MX stay with Meraki's Auto VPN.
- Feature — The other VPN peers of the Meraki organization are sent back as they were read and checked afterwards, and the old list is put back when one of them changed.
- How — `site_vpn_meraki.py` on `meraki.Dashboard`, asked from the server (`site_vpn._job`), not through a relay: a tag on the network, the VPN settings of the MX where needed, then `thirdPartyVPNPeers` with a read back. Stratum's stored key first; a refusal of the first write asks for a full-access key in the dialog (`_refused`: "may only read"). `site_vpn._firewall` returns an MX with `place` and `key` in place of an address and sign-in.
- API and data — `GET /site-vpn` marks an MX with `key`. `meraki_lab.Dashboard` answers the VPN settings, the peers and the tags, and takes their writes. No signed file changed.
- Migrations — none.
- Checks — `test_site_vpn_meraki.py`: 9 tests on the lab with a simulated FortiGate; `tests/site_vpn_app.py`: one more in Chromium (screenshots 18 to 20).
- Watch — Written from Meraki's OpenAPI document 1.77.0, not from a real organization. Not known: whether the list of peers comes with the keys for every key, whether a peer with a preset takes its policies back in the same write, and what a network without VPN lists as subnets (`vlans` and `singleLan` are asked then). IKEv2 from an MX sends all networks in one child SA, which an ASA with one SA for each pair may not take.
- Next — UniFi. Stratum's stored Firebox administrator for WatchGuard.

## 2026-12-29 · Claude · Site-to-site VPN on Sophos Firewall

- Branch `claude/site-to-site-vpn` · base `955c659` (`claude/easy-firewall-setup`) · tip is the commit adding this entry. Part of Sam's "all common firewalls".
- Feature — Connect two firewalls builds the tunnel on a Sophos Firewall too, with an administrator's sign-in you give for it, and with every other make Stratum builds on.
- How — `site_vpn_sophos.py` on `firewall_makes.Sophos` (XML API, port 4444): IPsec profile, an IP host for each network, the connection, two firewall rules through the zone VPN. Names take underscores for hyphens. A reply's status sits at a different depth for a connection and a removal of something in use answers 201, so `put` reads every code of a reply, `drop` checks none, and both are followed by a read of what is there.
- API and data — none new. No signed file changed.
- Migrations — none.
- Checks — `test_site_vpn_shells.py`: 79 tests, a Sophos Firewall over `httpx.MockTransport` (`Xg`), six more mixed pairs, a lost reply, a part in use.
- Watch — Written from the API documentation 21.5 and Sophos' Ansible module `sfos_ipsec_connection`, not from a running firewall. Least certain: the rows of a Get of `Interface` and `UnicastRoute`, the name of the schedule `All The Time`, and the tags of `VPNProfile`. The state of the tunnel is not read.
- Next — Meraki MX to other makes, UniFi.

## 2026-12-29 · Claude · Site-to-site VPN on OPNsense

- Branch `claude/site-to-site-vpn` · base `955c659` (`claude/easy-firewall-setup`) · tip is the commit adding this entry. Part of Sam's "all common firewalls".
- Feature — Connect two firewalls builds the tunnel on OPNsense too, with an API key and secret you give for it, and with every other make Stratum builds on.
- How — `site_vpn_opnsense.py` on `firewall_makes.OpnSense`: pre-shared key, connection, local, remote, one child per pair of networks, filter rules, apply and reconfigure; every added entry notes its own delete. A make may say `DH`; both ends use group 14 unless both offer 20. A certificate nobody confirmed comes to the dialog like an SSH key.
- API and data — none new. No signed file changed.
- Migrations — none.
- Checks — `test_site_vpn_shells.py`: 65 tests, OPNsense over `httpx.MockTransport` from its models and controllers, five more mixed pairs.
- Watch — Written from OPNsense's source on master, not from a running firewall. Least certain: the rows of `interfaces/overview/interfaces_info` and `diagnostics/interface/get_routes`, `enc0` as the interface of a rule, and the answer of `ipsec/service/reconfigure`.
- Next — Sophos, Meraki MX to other makes, UniFi.

## 2026-12-29 · Claude · Site-to-site VPN on WatchGuard

- Branch `claude/site-to-site-vpn` · base `955c659` (`claude/easy-firewall-setup`) · tip is the commit adding this entry. Sam named WatchGuard for the one-click tunnel.
- Feature — Connect two firewalls builds the tunnel on a WatchGuard Firebox too, with every other make Stratum builds on. You name its external interface and type its networks.
- Feature — The review says before anything is built that a Firebox end can be disabled but not deleted from Stratum, and where to delete the leftover.
- How — `site_vpn_watchguard.py`, on `watchguard_setup.session`: proposal, `bovpn-gateway`, one `bovpn-tunnel` for each pair of networks, `apply`. `TYPED` on a make tells the dialog to ask for the interface name. The coordinator chose "build it, switch off on failure" over "keep WatchGuard by hand" on 2026-12-29; Sam has not confirmed it.
- API and data — `POST /site-vpn/read` answers `typed`. `remote_results.SetupLine` part `limit`. No signed file changed.
- Migrations — none.
- Checks — `test_site_vpn_shells.py`: 52 tests, the Firebox over real SSH, five more mixed pairs. `tests/site_vpn_app.py`: six in Chromium.
- Watch — The CLI Reference v12.12 was read from a third-party copy of WatchGuard's PDF (`/mnt/project-files/watchguard-cli/`), because www.watchguard.com is not reachable from here. It spells `encryp-key-length` in three ways and its example of `bovpn-tunnel` differs from its syntax. Expect the first try on a real Firebox to need a correction. It uses a typed admin sign-in, not the administrator Stratum keeps for a Firebox.
- Next — Sophos, OPNsense, Meraki MX to other makes, UniFi. Use Stratum's own Firebox administrator so no sign-in is asked.

## 2026-12-29 · Claude · Site-to-site VPN on Cisco ASA, Juniper SRX and MikroTik

- Branch `claude/site-to-site-vpn` · base `955c659` (`claude/easy-firewall-setup`) · tip is the commit adding this entry. Sam asked that the button works on all common firewalls, each with each, except Meraki to Meraki.
- Feature — Connect two firewalls now also builds the tunnel on Cisco ASA, Juniper SRX and MikroTik, with each other and with FortiGate and Palo Alto.
- Feature — For a firewall that Stratum reaches over SSH, the dialog asks for an administrator's sign-in and shows the firewall's SSH key to compare before anything is sent. The sign-in is used for the tunnel and not stored.
- How — `site_vpn_shells.py` has one class per make on the SSH sessions of `firewall_makes.py`. Each entry of `site_vpn.MAKES` says `ROUTED` (routes into the tunnel; otherwise one selector for each pair of networks on both ends) and `SIGN` (nothing stored may change it, so every job needs a sign-in). An SRX gets `commit confirmed 5` and the second commit as the follow job.
- API and data — `site_vpn.Sign` gains `enable`, `pin` and `port`; `POST /site-vpn/{uid}/test` takes `signs` by firewall; answers gain `sign` and `fingerprint`. Jobs `vpn-*` may take as long as `firewall-*` (`site_jobs.limit`, `connection_checks.lifetime`, `fortigate_setup.seconds`). `remote_results`: `SetupLine` part `nat`, `VpnPlace.unit` and `log` optional with `nat` and `filter`, `Vpn.config`. No signed file changed.
- Migrations — none.
- Checks — `test_site_vpn_shells.py`: 41 tests over real SSH against simulated command lines, with a refused and a lost session at each kind of write, an SRX that was not confirmed, a key nobody compared, and eight mixed pairs through the server. `test_site_vpn.py` still passes. `tests/site_vpn_app.py`: five in Chromium.
- Watch — Simulated firewalls only. Least certain: what `show ip`, `show route` and `show crypto ipsec sa peer` print on an ASA, `show route table inet.0 terse` on Junos, and `print terse` on RouterOS 6. The ASA end needs the internet address on its own interface.
- Next — WatchGuard (the command reference at www.watchguard.com could not be read from here), Sophos, OPNsense, Meraki MX to other makes, UniFi.

## 2026-12-29 · Claude · Site-to-site VPN with one button

- Branch `claude/site-to-site-vpn` · base `955c659` (`claude/easy-firewall-setup`) · tip is the commit adding this entry. Sam asked for a site-to-site button between two firewalls that builds an IPsec tunnel.
- Feature — Connect two firewalls with one button: choose them, see what Stratum will add to each, and it builds an IPsec tunnel with its routes and rules, then checks that it is up. For FortiGate and Palo Alto, in any combination.
- Feature — When the other firewall is another make or not yours, Stratum builds its own end and shows what to enter on the other, with a key it makes.
- Feature — If one firewall fails, Stratum takes the tunnel back on both. A tunnel it built is removed from both with one click.
- How — `site_vpn.py` keeps one row for each tunnel and does one job at one firewall for each request of the page, so a closed page can be gone on with. `site_vpn_side.py`, `site_vpn_fortigate.py` and `site_vpn_paloalto.py` work at the firewalls, `site_vpn.js` is the dialog. A stored key that may only read leads to a question for an administrator's sign-in, used and not stored.
- API and data — `GET /site-vpn`, `POST /site-vpn/read`, `/site-vpn/plan`, `/site-vpn`, `/site-vpn/{uid}/step`, `/remove`, `/test`, `GET /site_vpn.js`. Jobs `vpn-*` ride on `fortigate_setup.run`. `remote_results.Check` gains `vpn` and `left`, `SetupLine` the parts `tunnel` and `routes`. `flare_paloalto.Gate.fit` takes the texts to say when a firewall does not fit, so adding a Palo Alto firewall no longer speaks of Flare's list. No signed file changed.
- Migrations — 197 (`site_vpns`). The pre-shared key is in it, encrypted, only while a tunnel is being built.
- Checks — `test_site_vpn.py`: 40 tests, both makes simulated from vendor documentation over `httpx.MockTransport`, with failures at every write, a refused commit, a read-only key and an interrupted build; its 26 server tests also on PostgreSQL 16. `tests/site_vpn_app.py` in Chromium, wide and at 390 px. Full suite on SQLite in four parts: 4,527 passed, 43 skipped, 0 failed.
- Watch — Simulated firewalls only, nothing was tried on a real one. Least certain: the JSON of FortiOS `monitor/vpn/ipsec`, and the answers of `show routing route` and `show vpn ipsec-sa` on PAN-OS. Not run: the whole suite on PostgreSQL, the Docker images.
- Next — Sam asked on 2026-12-29 for every common make, each with each, except Meraki to Meraki. They follow on this branch, WatchGuard first. Try it on two spare firewalls.

## 2026-12-30 · Claude · Spanning tree priority on Junos

- Branch `claude/switch-junos-stp` · base `fa68829` (`claude/switch-vendor-gaps`, PR 67, not on main yet) · tip is the commit adding this entry.
- Feature — The spanning tree priority of a Juniper switch can be set from Configure, for RSTP and MSTP.
- Feature — Link aggregation on Cisco Business 250 and 350 switches can be set from Configure: the ports of a port-channel, with LACP or always on, its VLANs and its description.
- How — `drivers.SWITCH_TOPICS["junos"]` has `stp`; `STP_MODES["junos"]` is RSTP and MSTP. `_stp_junos` reads which of `protocols rstp|mstp|vstp|stp` the switch has and its `bridge-priority`; `_junos_stp_lines` writes `set protocols <protocol> bridge-priority <n>k` or deletes it for the default. `switch_valid` and `switch_config._stp_item` refuse a change of protocol. Source: Juniper, Spanning-Tree Protocols User Guide, "Configuring MSTP" (`set protocols mstp bridge-priority 16k`, shown as `bridge-priority 16k;`) and the `bridge-priority` statement (levels `[edit protocols rstp]` and `[edit protocols mstp]`, 0 through 61,440 in increments of 4096, default 32,768).
- API and data — none; `stp_modes` lists the two for these switches.
- Migrations — none.
- Checks — `test_switch_vendors.py` (`test_junos_spanning_tree` new), `test_port_vendors.py`, `test_switch_config.py`, `test_deploy.py`, `test_product_name.py`; `tests/switch_config.cjs` in Chrome. Not run: the full Python suite, PostgreSQL, any real switch.
- Next — Access lists on Cisco Business and Junos (firewall filters); spanning tree, access lists and link aggregation on ArubaOS-Switch and SONiC; spanning tree and access lists on AOS-CX; the port settings still greyed out.
- Watch — The second Feature line repeats the entry below, which is not released yet; drop it here if PR 67 is released first. MSTP instances (`msti`) and VSTP are left to the console.

## 2026-12-30 · Claude · Link aggregation on Cisco Business switches

- Branch `claude/switch-vendor-gaps` · base `bcf22b3` (main) · tip is the commit adding this entry. Follows `claude/switch-config-overhaul`, which is on main.
- Feature — Link aggregation on Cisco Business 250 and 350 switches can be set from Configure: the ports of a port-channel, with LACP or always on, its VLANs and its description.
- How — `drivers.SWITCH_TOPICS["cbs"]` has `lags`, `LAG_MAX["cbs"]` is 8. `_cbs_lags` reads the ports and the port-channels (one is listed once it has a port); `_cbs_lag_lines` writes `interface po<n>` with the lines of `port_lines`, and `channel-group <n> mode on|auto` or `no channel-group` on each port, shut first when it leaves. `_other_ok` refuses one without ports and passive LACP. Source: Cisco Business 350 CLI guide, "Port Channel Commands" (`channel-group port-channel mode {on | auto}`, `no channel-group`), "Introduction" (`interface po1`) and "Ethernet Configuration Commands" (`description`, `shutdown` on a port channel).
- API and data — none; `GET /devices/{id}/switch-config` lists `lags` among the topics of these switches.
- Migrations — none.
- Checks — `test_switch_vendors.py` (`test_cisco_business_link_aggregation` and `…_from_the_form`, new, with a simulator of the ports), `test_cbs.py`, `test_port_vendors.py`, `test_switch_config.py`, `test_port_config.py`, `test_deploy.py`, `test_product_name.py`; `tests/switch_config.cjs` in Chrome. Not run: the full Python suite, PostgreSQL, any real switch.
- Next — Access lists on Cisco Business; spanning tree, access lists and link aggregation on ArubaOS-Switch and SONiC; spanning tree and firewall filters on Junos; spanning tree and access lists on AOS-CX; the port settings still greyed out.
- Watch — The number of port-channels (8) is not on the pages read: a 250 has fewer and refuses the line, which Stratum reports. A port-channel that holds settings but no port is not listed; adding it again writes from the defaults, and the read-back catches a difference. The running configuration is read as `interface Port-Channel<n>` or `interface po<n>`; no real output was at hand.

## 2026-12-30 · Claude · Combined release: adding a relay, configuring switches, switch faces

- Branch `claude/release-1230b` · base `3fd591a` (main) · tip is the commit adding this entry. Joins `claude/relay-download-choices` e60572a, `claude/switch-config-overhaul` f3fe040 (PR 66) and `claude/switch-face-restyle` 40b1bfe. Sam asked on 2026-12-30 to put all of it on main.
- Feature — Adding a Stratum Relay starts with one question: Installer (ISO), Linux or Windows. The window then shows only the steps of your choice, in a few words each. The installer asks for a mini PC or a virtual machine and has one download button.
- Feature — Download under Relays has the same three choices, now with both installers (ISO). The DHCP/DNS agent, the Docker files, the relay kit and the checksums are under Other files and checksums.
- Feature — The Stratum Relay setup wizard offers the installer (ISO) too.
- Feature — Configuring a switch is the same on every make: the same menu, the same forms and the same three steps, Settings, Review and Apply.
- Feature — Every review shows the commands for that switch's own software, with a Copy button. The commands are the only part that differs between makes.
- Feature — The Ports page of Configure shows the front of the switch. Tick several ports, or Ctrl-click them on the switch, and edit them together.
- Feature — A port change is reviewed before it is sent, like every other change to a switch.
- Feature — A setting or topic that Stratum has no commands for on a switch stays in its place, greyed out, and says so.
- Feature — Spanning tree on Cisco Business 250 and 350 switches can be set from Configure: RSTP or MST, and how likely the switch is to be the root.
- Feature — Edge port and BPDU guard can be set on the ports of Dell OS10 and ArubaOS-Switch switches, and BPDU guard on Cisco Business 250 and 350.
- Feature — Switch faces have a cleaner look on every make: sharper ports, empty sockets that show their contacts, and one outline around the ports you select. Each vendor keeps its own faceplate.
- API and data — See the entries below. No signed file changed.
- Migrations — none.
- Watch — Not tried on real switches.
- Next — Site-to-site VPN and the Nexus fabric page.

## 2026-12-30 · Claude · VXLAN fabric: Nexus switches with BGP EVPN

- Branch `claude/vxlan-fabric` · base `955c659` (main) · tip is the commit adding this entry. Sam asked for work on the Nexus features and for Stratum to be really good at managing VXLAN and EVPN.
- Feature — Network › VXLAN fabric shows the Nexus switches that carry networks between each other over BGP EVPN: tunnels, neighbors, networks, tenants, and which switch has what.
- Feature — Stratum compares the switches of a VXLAN fabric and says which one stands apart, such as another gateway, a network that one of two paired switches lacks, or a tunnel that is missing, with what to do. These are issues, so alerts work for them.
- Feature — An administrator adds and removes networks and tenants of a VXLAN fabric on several Nexus switches at once. The review shows every line and refuses what would not fit the other switches, each switch holds an undo, and a switch that refuses goes back to what it had.
- API and data — `GET /fabric?site=`, `GET /fabric/status?devices=`, `POST /fabric/read`, `POST /fabric/change`, `GET /fabric.js`. New `fabric.py`, `fabric.js`. `drivers.FabricMonitor` reads beside a poll of `nxos`: four show commands every 5 minutes, `show running-config` once an hour, of which only parsed values are kept. `switch_config.py` has the topics `networks` and `tenants` for `nxos`; its VLAN and interface forms leave what belongs to a fabric alone. `remote_results.Switch.fabric` (`_fabric`). Issue kinds `fabric_down` and `fabric_mismatch`.
- Migrations — 198 (`fabric_state`).
- Checks — Full suite on SQLite: 4,551 passed, 43 skipped, 7 failed. Six expected the old list of commands, files or settings; one showed that `/fabric/status` echoed the id of a switch of another organization that the caller had sent, which is now a 404. After the fixes those 7 and the files around them passed, not the whole suite again. `test_fabric.py` and `test_tenant_isolation.py` also on PostgreSQL 16. `tests/fabric_app.py` (wide and phone) and `tests/menu.cjs` in Chromium. `drivers.fabric_parse` read one published NX-OS 9.3(4) configuration. The Docker images were not built.
- Checks — 2026-12-30, with `claude/release-1230b` bcf22b3 merged in: full suite on SQLite 4,603 passed, 43 skipped, 1 failed (`test_app.py::test_relative_assets`, corrected by bcf22b3; `test_app.py`, `test_fabric.py` and `test_product_name.py` passed after it). `tests/fabric_app.py`, `tests/switch_config.cjs` and `tests/menu.cjs` in Chromium. PostgreSQL not run again.
- Watch — Not tried on a real Nexus. Changes need NX-OS 9.3 or newer. `drivers.py`, `switch_config.py` and `remote_results.py` changed, so every relay takes one update. No signed file changed.
- Next — Try it on a lab leaf pair. Then: building a new fabric (underlay, nve1, BGP), editing a network in place, DHCP relay on a gateway, other vendors.

## 2026-12-30 · Claude · Security audit

- Branch `claude/security-audit` · base `cceebae` (main) · tip is the commit adding this entry. Sam asked for a full audit, above all of sign-in and stored credentials, and to put it on main once the findings are fixed.
- Fix — Signing in and other requests have size limits, so a stranger cannot overload the server with very large or specially built ones.
- Fix — A viewer's syslog search no longer finds user names that viewers are not shown.
- Fix — Updates bring the operating system fixes of the server's images.
- API and data — `body_limit.BodyLimit` (new, in front of the console, behind `firewall_web.Gate`) answers 413: a route that takes more than 1 MB needs a session, more than 16 MB needs its own rule there. `sso._check_shape` runs before a SAML signature is checked. `sso._refresh_due` paces metadata reads. `syslog_intake.messages` filters a viewer's hits again after masking. `api.access_websocket` covers the older Access gate. `gateway.authorize` refuses a disabled account. Base images are named by digest. `requirements-updater.lock` and `requirements-ha.lock` are new; the updater restarts itself when the first changes. websockets 17.4 on the server. No signed file changed.
- Migrations — none.
- Checks — Full suite on SQLite: 4,531 passed, 43 skipped. PostgreSQL, the changed areas: 222 passed, 2 skipped; the full suite there was not run. Ruff. `pip-audit` on the four lock files. The size limits against a running server.
- Watch — The three images were not built: no Docker here. Both new lock files were installed with their hashes on Linux x86-64. The first upgrade fetches new base images. A single sign-on response with more than 64 different XML namespaces is refused; real ones have about ten.
- Next — [security.md](docs/security.md#december-30-2026-full-audit) lists what is open. With the next signed install: cryptography 51.0.1 and websockets 17.4 for relays, and `events.query` (System log search ignores `_` and `%`).

## 2026-12-30 · Claude · Shorter steps for the installer (ISO)

- Branch `claude/relay-download-choices` · base `1165acf` · tip is the commit adding this entry. Sam asked for less text on 2026-12-30.
- Feature — The steps for the installer (ISO) of a Stratum Relay are down to a few words each. The guide has the details.
- API and data — none, only texts in `index.html`.
- Migrations — none.
- Checks — `tests/add_relay.cjs`, `test_app.py`, `test_product_name.py`, `test_release_notes.py`. Not run: the full suite, only texts changed.
- Watch — Keep the warning that the disk is erased.
- Next — Release to main on Sam's word.

## 2026-12-30 · Claude · One choice of three to add a Stratum Relay

- Branch `claude/relay-download-choices` · base `26c18c8` (main) · tip is the commit adding this entry. Sam asked for it on 2026-12-30.
- Feature — Adding a Stratum Relay starts with one question: Installer (ISO), Linux or Windows. The window then shows only the steps of your choice. The installer asks for a mini PC or a virtual machine and has one download button.
- Feature — Download under Relays has the same three choices, now with both installers (ISO). The DHCP/DNS agent, the Docker files, the relay kit and the checksums are under Other files and checksums.
- Feature — The Stratum Relay setup wizard offers the installer (ISO) too.
- API and data — `GET /connectors/downloads` also returns `linux`, the one-line install (`site_install.line`), or null without a public certificate. In the page, `#add-relay` replaces `#box-setup`, `#site-downloads` and the free-standing `#pair-connector`; `downloadIso` in `app.js` serves the three places. The wizard no longer lists Windows with Docker; it stays under Other ways to install.
- Migrations — none.
- Checks — Full SQLite suite 4,514 passed, 0 failed. `tests/add_relay.cjs` (new: with and without a public certificate, desktop and phone), connector_stock, tenancy, centered, menu and sensor_page. A hub with its own certificates was tried by hand. Main `cceebae` was merged in after that run; the tests of the files it changed and of the relay pages were run again. `tests/browser.cjs` stops at line 569 as on main, so its changed connector steps did not run. PostgreSQL not run: no query changed.
- Watch — The real ISO is not downloaded in the test, `box_image` is replaced there. Nothing signed changed.
- Next — Release to main on Sam's word.

## 2026-12-30 · Claude · Configure a switch: joined with the bug check

- Branch `claude/switch-config-overhaul` · merges main `cceebae` (the bug check of the whole platform); tip is the commit adding this entry. The public lines of the three entries below are said again here, because a release takes them from the top entry.
- Feature — Spanning tree on Cisco Business 250 and 350 switches can be set from Configure: RSTP or MST, and how likely the switch is to be the root.
- Feature — Edge port and BPDU guard can be set on the ports of Dell OS10 and ArubaOS-Switch switches.
- Feature — BPDU guard can be set on the ports of Cisco Business 250 and 350 switches.
- Feature — Configuring a switch is the same on every make: the same menu, the same forms and the same three steps, Settings, Review and Apply.
- Feature — Every review shows the commands for that switch's own software, with a Copy button. The commands are the only part that differs between makes.
- Feature — The Ports page of Configure shows the front of the switch. Tick several ports, or Ctrl-click them on the switch, and edit them together.
- Feature — A port change is reviewed before it is sent, like every other change to a switch.
- Feature — A setting or topic that Stratum has no commands for on a switch stays in its place, greyed out, and says so.
- API and data — none beyond the entries below.
- Migrations — none.
- Checks — after the merge: `test_port_vendors.py`, `test_switch_vendors.py`, `test_port_config.py`, `test_switch_config.py`, `test_cbs.py`, `test_deploy.py`, `test_product_name.py`; `tests/switch_config.cjs` in Chrome. Not run: the full Python suite, PostgreSQL, any real switch.
- Next — As in the entries below.
- Watch — `tests/browser.cjs` merged without a conflict but was changed on both sides.

## 2026-12-30 · Claude · Spanning tree on Cisco Business switches

- Branch `claude/switch-config-overhaul` · base `26c18c8` (main) · tip is the commit adding this entry.
- Feature — Spanning tree on Cisco Business 250 and 350 switches can be set from Configure: RSTP or MST, and how likely the switch is to be the root.
- How — `drivers.SWITCH_TOPICS["cbs"]` has `stp`; `STP_MODES["cbs"]` is RSTP and MST. `_cbs_stp` reads `spanning-tree mode` (RSTP when unsaid), `spanning-tree priority` and `no spanning-tree`; `_cbs_stp_lines` writes the first two. A switch in another mode is shown and left alone, as on the other makes. Source: Cisco Business 250 and 350 CLI guides, "Spanning Tree Commands" (`spanning-tree mode {stp | rstp | mst | pvst | rapid-pvst}`, default RSTP; `spanning-tree priority <0–61440>`, a multiple of 4096, `no spanning-tree priority`).
- API and data — none. `stp_modes` of `GET /devices/{id}/switch-config` lists the two modes for these switches.
- Migrations — none.
- Fix — Editing several ports together opens again (the commit before this one on the branch broke it; never released).
- Checks — `test_switch_vendors.py` (`test_cisco_business_spanning_tree` new), `tests/switch_config.cjs` in Chrome. Not run: the full Python suite, PostgreSQL, any real switch.
- Next — Spanning tree on ArubaOS-Switch, AOS-CX, Junos and SONiC; access lists and link aggregation where `SWITCH_TOPICS` has none; the port settings named in the entry below.
- Watch — `claude/switch-face-restyle` owns how the switch face looks. Its rules select `#ss-ports` and `#ss-face-window` too; once it is in, the copies of the `#ss-ports button.jack`, `#ss-ports` security-lock and `#ss-face-window` rules in `style.css` can go (keep `.ss-face` and `#ss-ports button:disabled`). Left out on purpose: the trees for each VLAN on Cisco Business (`spanning-tree vlan <2-4094> priority` leaves VLAN 1 to `spanning-tree priority`, and the modes hold 126 VLANs) and MST instances 1 to 7.

## 2026-12-30 · Claude · Edge port and BPDU guard on more makes

- Branch `claude/switch-config-overhaul` · base `26c18c8` (main) · tip is the commit adding this entry. The first of the greyed-out settings of the entry below.
- Feature — Edge port and BPDU guard can be set on the ports of Dell OS10 and ArubaOS-Switch switches.
- Feature — BPDU guard can be set on the ports of Cisco Business 250 and 350 switches.
- How — `drivers.PORT_FEATURES` for `os10`, `aoss` and `cbs`. `_port_os10` keeps what `port_parse` already read; `_port_aoss` reads the `spanning-tree <port-list> …` lines of the whole switch; `other_port_lines` writes them. `BPDU_TWO` names the makes where BPDU guard of one port is on or off, with no switch default (`portconfig.js` has the same list). Sources: Dell SmartFabric OS10 User Guide 10.5 ("EdgePort", "BPDU extensions": `spanning-tree port type edge`, `spanning-tree bpduguard enable|disable`); Aruba 2530 Advanced Traffic Management Guide 16.09 ("Configuring per-port spanning tree": `[no] spanning-tree <port-list> admin-edge-port`, `bpdu-protection`); Cisco Business 250 and 350 CLI guides, "Spanning Tree Commands" (`spanning-tree bpduguard {enable | disable}`, `no spanning-tree bpduguard`).
- API and data — none. The port form offers the fields by `features`, as before.
- Migrations — none.
- Checks — `test_port_vendors.py` (`test_edge_port_and_bpdu_guard` new, its OS10 and ArubaOS-Switch simulators take the lines), `test_port_config.py`, `test_switch_config.py`, `test_switch_vendors.py`, `test_platforms.py`, `test_replacement.py`, `test_ports.py`, `test_cbs.py`, `test_safe_undo.py`, `test_deploy.py`, `test_product_name.py`. Not run: the full Python suite, PostgreSQL, any real switch.
- Next — The rest of the greyed-out settings. Looked at and left for now: PoE on Junos (`set poe interface <name> disable` is documented, but turning it back on depends on `interface all`, which the port's settings do not carry), edge port on Junos (under the protocol the switch runs), PoE and speed on EOS and everything on AOS-CX (not yet read in the vendors' references).
- Watch — The "no" form of `spanning-tree port type edge` on OS10 and the ArubaOS-Switch `bpdu-protection` syntax line were not on the pages read; they follow the guides' own pattern. `docs/port-config.md` used to say BPDU guard works differently on Cisco Business; both CLI guides document the interface command used here. None of it ran on a real switch.

## 2026-12-30 · Claude · Configure a switch: one flow for every make

- Branch `claude/switch-config-overhaul` · base `26c18c8` (main) · tip is the commit adding this entry. Sam asked for it on 2026-12-30, with the Meraki dashboard as the model. The remote console is untouched.
- Feature — Configuring a switch is the same on every make: the same menu, the same forms and the same three steps, Settings, Review and Apply.
- Feature — Every review shows the commands for that switch's own software, with a Copy button. The commands are the only part that differs between makes.
- Feature — The Ports page of Configure shows the front of the switch. Tick several ports, or Ctrl-click them on the switch, and edit them together.
- Feature — A port change is reviewed before it is sent, like every other change to a switch.
- Feature — A setting or topic that Stratum has no commands for on a switch stays in its place, greyed out, and says so.
- How — `portConfig.steps`, `commands` and `wireCopy` in `portconfig.js` draw the step bar and the Commands box for every form (`switchsetup.js` uses them too). The port form's `form` plans and hands over to `review`; `manyRun` always waits for one click after its checks. `switchSetup.frame` lists every topic (`MENU`), `absent` is the page of one Stratum cannot change, `ports` draws `switchFace.render` under the id `ss-ports` and keeps the ticked ports in `chosen`, `several` mounts `portConfig.many`.
- API and data — none. The server is unchanged.
- Migrations — none.
- Checks — `tests/switch_config.cjs` (new) in Chrome against `tests/switch_lab.py` (new): one simulated switch of each of the ten makes, the menu and the forms compared between them, a port and a VLAN changed on each, two ports together; three runs in a row. `tests/safe_undo.cjs`, `tests/menu.cjs`. `test_deploy.py`, `test_product_name.py`, `test_port_config.py`, `test_switch_config.py`, `test_switch_vendors.py`, `test_port_vendors.py`, `test_platforms.py` (195 passed). `ruff`, `node --check`. `tests/browser.cjs` still stops at line 335 (`#console-key`) as on main, so its port steps, rewritten for the review, did not run. Not run: the full Python suite (no server code changed), PostgreSQL, the offline demo, a phone width, any real switch.
- Next — The greyed-out parts, each from the vendor's documentation: port settings beyond the basics on Junos, OS10, SONiC, AOS-CX, ArubaOS-Switch and EOS; spanning tree and access lists where `drivers.SWITCH_TOPICS` has none; link aggregation on SONiC, ArubaOS-Switch and Cisco Business.
- Watch — `claude/bug-check` and the security audit of the same day may touch `portconfig.js` and `switchsetup.js`. `tests/switch_lab.py` reuses the simulators of the pytest files, so it follows them.

## 2026-12-30 · Claude · New look for the switch faces

Branch `claude/switch-face-restyle` on main `cceebae`. sam asked for it with an example picture: one style for ports, cages, screws and selection on every make, vendor finishes and layouts kept. Only `socket()` in `visuals.js` and the face rules of `style.css`; see [switch-face.md](docs/switch-face.md#look).

- Feature — Switch faces have a cleaner look on every make: sharper ports, empty sockets that show their contacts, and one outline around the ports you select. Each vendor keeps its own faceplate.
- API and data — none. Migrations — none.
- Checks — `tests/switch_face.cjs`, `tests/motion.cjs`, `tests/centered.cjs`; faces of 14 models compared before and after; device page in the demo on desktop, phone and Daylight; merged locally with `claude/switch-config-overhaul`, its Ports page on Dell with two ports selected. `tests/browser.cjs` stops at line 569 (client link to its port) and `tests/switch_config.cjs` at line 112, both the same without this change. Not run: pytest (no Python changed).
- Next — After merging with PR 66, remove its `#ss-ports button.jack` and `#ss-face-window` copies: the shared rules cover them.
- Watch — The svg class `.frame` is now `.well`.

## 2026-12-30 · Claude · Bug check of the whole platform

- Branch `claude/bug-check` · base `26c18c8` (main) · tip is the commit adding this entry. Sam asked for a full bug check with the fixes; the security audit is a thread of its own that follows.
- Fix — A link that went down or came back while a switch did not answer is now noticed at the first answer. Before, such a link problem could stay on Monitoring for ever, or never appear. Old ones that no longer apply close by themselves.
- Fix — A power supply, fan or temperature that recovered closes its problem, also on switches that log the recovery as critical (Nexus and Catalyst).
- Fix — Log messages about 2.5 and 5 gigabit ports are matched to the right port, and the wizards offer these ports.
- Fix — Top talkers and link problems no longer miss a poll when a roaming Wi-Fi client is listed at two access points.
- Fix — The result of a scheduled restart or a clock check is kept when the switch answers slowly.
- Fix — Searching logs for text with an underscore or a percent sign finds it.
- Fix — A wrong value while setting up a new organization says which field is wrong instead of "internal error".
- API and data — `DataError` and `OverflowError` answer 422 (a number past 64 bits, or a NUL character on PostgreSQL, gave a 500 on many routes). `tenancy.checked` answers a nested model's error as a 422. `db.like` escapes a LIKE term, the query needs `ESCAPE`. `issues.answered` is the last sample with ports, `issues.settle` closes `link_down` and `err_disabled` of ports that are up or shut. `poll.claim` gives 150 seconds when a clock check or a restart rides along, as `connector_hub.claim_poll` did. Tasks started beside the relay link are held until they end (`site_relay._keep`). `/connectors/trust` refuses a CA with other than ASCII text. No signed file changed.
- Migrations — none.
- Checks — Full suite on SQLite: 4,526 passed, 43 skipped. PostgreSQL, the changed areas: 331 passed, 2 skipped; the full suite there was not run. Ruff. In Chrome: switch face, safe undo, NOC and Wi-Fi settings. Before the fixes, every read route and most write routes were sent unusual values on both databases, and the pages were clicked through with a filled database.
- Watch — `events.py` is in the signed installs, so its own search (System log) still drops `_` and `%`: fix it with the next signed install. `tests/browser.cjs` had not been kept up for a long time: it is up to date to line 568, and the rest, from a client opened out of Clients on, still expects older pages. Its steps were not all compared by hand. Not tried on real switches.
- Next — The security audit. The rest of `tests/browser.cjs`.

## 2026-12-30 · Claude · Devices open in the center of the screen

- Branch `claude/centered-devices` · base `84b7ad6` (main) · tip is the commit adding this entry. Sam asked for it on 2026-12-30.
- Feature — Switches, firewalls and other devices, access points, clients and people under Administrators open in the center of the screen instead of at its side. On a phone they fill the screen.
- Fix — A person's details under Administrators open on a phone too.
- Fix — On a phone, the buttons above a switch are no longer cut off.
- API and data — none. `#detail`, `#ap-panel`, `#client-panel` and `#client-drill` share one rule in `style.css`; `#person-panel` is a dialog in `index.html` now.
- Migrations — none.
- Checks — `tests/centered.cjs` (new, four screen sizes), `tests/tenancy.cjs` (a person's window added), menu, switch face, motion and sensor page; `test_deploy.py`, `test_product_name.py`, `test_release_notes.py`. `tests/browser.cjs` fails at line 335 (`#console-key`), the same on main without this change. Not run: the full Python suite, no Python changed.
- Watch — `claude/*` for the bug check of the same day may touch the same files. `tests/browser.cjs` is behind the console in more than one place.
- Next — Release with the bug fixes.

## 2026-12-30 · Claude · Combined release: the signed installers 2026.12.29.21

- Branch `claude/release-1230a` · base `9d69f1b` (main) · tip is the commit adding this entry. Joins `claude/relay-install-parity` 92e60c7, which Sam signed.
- Feature — Every install opens TCP 447 for the relay's own web page, for the site's own networks only. Relays in Docker get it with the update of their install, when the port is free.
- Feature — A relay installed from Stratum's image takes a new network address from its own page, once it has this update of its install.
- Feature — A Stratum Relay you install on your own Ubuntu or other Linux server now allows the same as one from the installer: packet capture, intrusion detection (in Docker, from 4 GB of memory), decoys and DNS blocking. Nothing opens until you turn it on in Stratum. Where the server already uses TCP 23, 80, 445 or port 53, decoys or DNS blocking stay off.
- Feature — The installer for a mini PC or a virtual machine is the recommended way in Sites › Stratum Relays and opens first. The guide lists what each way to install does and what Windows cannot do.
- Fix — A folder where the relay's restart request belongs no longer stops the security check of a relay from the installer.
- API and data — See the three entries below. Signed: Windows, Docker and Linux installs 2026.12.29.21.
- Migrations — none.
- Checks — Full suite: SQLite 4,514 passed; PostgreSQL 4,525 passed, 1 failed: `test_box_screen.py` computed "700 seconds from now" when the run started and used it minutes later. It is a day now, the only change after those runs; the file passes on both. Upgrade rehearsed on the built image. `web_port` run with a real Docker: 447 is published once, and not when something else holds it.
- Watch — Not tried: these installers and the update to them on a real relay, and TCP 447 on a real relay. Docker Desktop on Windows does not publish 447 yet.
- Next — Upgrade one relay of each kind and open its page.

## 2026-12-29 · Claude · Combined release: a relay's network address on its own page

- Branch `claude/release-1229m` · base `955c659` (main) · tip is the commit adding this entry. Joins `claude/relay-page-settings` 4f6b532 and `claude/flare-import` 9be928b.
- Feature — On a relay installed from Stratum's image, its own page at the site sets the network address: automatic or fixed, with subnet mask, router, DNS servers and network socket. If the relay does not reach Stratum with new settings within a minute, it goes back to the old ones by itself. The relay needs the next update of its install for this; until then the page says so.
- Feature — The relay's page shows the relay's clock and says when it differs from your computer's.
- API and data — See the two entries below. No signed file changed.
- Migrations — none.
- Watch — The page's part is here; the part that changes the address (`box_screen.py`) waits in `claude/relay-install-parity` for Sam's signature. Not tried on a real relay.
- Next — `claude/relay-install-parity` after Sam's signature.

## 2026-12-29 · Claude · Set a relay's network address from its own page

- Branch `claude/relay-page-settings` · base `955c659` (main) · tip is the commit adding this entry. Sam asked to configure relays from the page on port 447 when on site. The root side is `e863a9f` (`claude/relay-box-network`), merged into `claude/relay-install-parity` as `1ff78a5` and built as Docker and Linux install 2026.12.29.21, which waits for Sam's signature.
- Feature — On a relay installed from Stratum's image, its own page at the site sets the network address: automatic or fixed, with subnet mask, router, DNS servers and network socket. If the relay does not reach Stratum with new settings within a minute, it goes back to the old ones by itself.
- Feature — The relay's page shows the relay's clock and says when it differs from your computer's.
- API and data — Page: `POST /api/network`, `network` in `/api/state`. `feed_serve.network_check`, `Quiet.network`, `Quiet.network_ask`; `connector.PageHost` writes `network-request.json` in the relay's state and reads `updater/box-network.json`. Event kind `network` from a relay's page (`connector_web.Event`). `box_screen.py` (signed, on the other branch): `asked`, `remote`, `Remote`. Nothing signed changed on this branch.
- Migrations — None.
- Checks — `test_connector_web.py`: 27 passed on SQLite and on PostgreSQL; with the connector update, deploy, firewall list, relay log, product name, key and signed install tests 145 passed, 5 skipped. `test_box_screen.py` on `claude/relay-box-network`: 55 passed, 1 skipped. The request a real `PageHost` writes was fed to the real `box_screen.Remote` once by hand and gave the expected netplan file. The page in Chrome.
- Watch — This is the one path from the relay's container to root on a box: values only, each through `box_screen.settings`, undone without the page. A relay that reaches Stratum but whose new address the person on site cannot reach keeps the new address: Stratum shows it. Before a relay has ever connected it has no page, so a site without DHCP still needs the keyboard for the first address. Not run on a real box.
- Next — Try it on a box after 2026.12.29.21 is signed. A page before the first connection would need a sign-in that does not come from Stratum, for example the claim code on the relay's screen.

## 2026-12-29 · Claude · Add any firewall with one sign-in

- Branch `claude/easy-firewall-setup` · base `4e6f72e` (`claude/release-1229k`) · tip is the commit adding this entry. Sam asked that Add a firewall asks for an API key or the admin sign-in and does the whole setup, SNMP and syslog included, and to commit it to main.
- Feature — Add a firewall in one form: choose the make, give its address and an admin sign-in or API key. Stratum shows what it will change, then sets up SNMP and logging, tests SNMP and adds the firewall. For FortiGate, Palo Alto, Cisco ASA, Juniper SRX, Check Point, MikroTik, OPNsense, Sophos and WatchGuard.
- Feature — The sign-in you give for a firewall is used once and not stored. When a step fails, Stratum takes its changes back and says what it could not.
- How — `firewall_setup.py` (models, tickets), `firewall_makes.py` (one class per make), `add_firewall.js`. Replaces `fortigate_setup.js` and the adding half of `watchguard_setup.js`; their routes stay. A commit or a plugin that takes minutes ends the first request with a ticket, encrypted, for half an hour.
- API and data — `POST /firewall-setup/check`, `POST /firewall-setup`, `POST /firewall-setup/finish`, `GET /add_firewall.js`; `GET /fortigate_setup.js` is gone. Jobs `firewall-*` ride on `fortigate_setup.run`, up to 82 seconds. `remote_results.Check` gains `kept`, `SetupLine` the parts `plugin` and `traffic`. A new device's password may have 2,100 characters, for a PAN-OS API key. The server signs in over the relay's tunnel, so a relay gets no password. No signed file changed.
- Migrations — none.
- Checks — `test_firewall_setup.py`: every make simulated from vendor documentation, over real SSH, SNMP and `httpx.MockTransport`, one test through a real Stratum Relay. `tests/add_firewall_app.py` and `tests/watchguard_setup_app.py` in Chromium, wide and at 390 px, and `tests/meraki_app.py`. Full suite on SQLite in six parts, on `32ddca6`: 4,485 passed, 43 skipped, 2 failed, both from the relay's web page and fixed in `4e6f72e`, where they pass. Not run: PostgreSQL, the Docker images.
- Watch — Not tried on any real firewall. Least certain: PAN-OS SNMP protocol names, FortiOS sign-in before 7.x, Check Point's messages. Firepower, SonicWall, pfSense and Barracuda stay by hand: no documented way found.
- Next — Try one spare firewall of each make.

## 2026-12-29 · Claude · Stratum Flare's modules load in any order

- Branch `claude/flare-import` · on main 4e6f72e · tip is the commit adding this entry. Found by the thread that releases to main.
- API and data — None. `import flare` or `import reports` as the first module failed, because `firewall_feeds.py` read `flare.ROOM` while `flare.py` was half loaded. The number is `threat_sources.FLARE_ROOM` now. The server's own programs always loaded in an order that works. Migrations: none.
- Checks — SQLite, only Flare, threat and firewall lists and reports: 215 passed. Each `flare*.py`, `reports.py`, `firewall_feeds.py`, `threat_feeds.py`, `plugins.py` and `incidents.py` loaded alone. Not run: the full suite and PostgreSQL.
- Watch — Deleting the temporary folder of a passed test failed three times in full parallel runs ("Directory not empty": `test_connector_link_faults.py`, `test_hardening.py`, `test_flare_known.py`). Eight runs of the last two at the same time did not show it. The cause is not known.

## 2026-12-29 · Claude · Combined release: the relay's own page, WatchGuard and Meraki set up by Stratum

- Branch `claude/release-1229k` · base `5858c24` (main) · tip is the commit adding this entry. Joins `claude/relay-web-page` 8269a6d, `claude/watchguard-setup` 6edbba1 and `claude/meraki-managed` e50695f.
- Feature — Every Stratum Relay has its own page at its site, at https://its-address:447: whether it reaches Stratum, a connection test that says which step fails, a proxy setting, its log, and a restart.
- Feature — An administrator of the site signs in at a relay's page with their Stratum account. The password is typed at Stratum only and never reaches the relay.
- Feature — Each relay has its own sign-in for its page, shown under Relays › the relay › Its own page at the site. Its password changes every 12 hours, works while the relay cannot reach Stratum, and can be changed at once.
- Feature — Sign-ins, changes and restarts made at a relay's page appear in the relay's history and in the audit log. The page can be turned off for each relay.
- Feature — Add a WatchGuard Firebox with its admin sign-in: Stratum shows every change first, then makes its own administrator, sets up SNMP, a policy for it and logging to the Stratum Relay, and tests SNMP. The sign-in you give is not stored.
- Feature — Stratum manages the passwords of a Firebox it set up. Access Stratum manages on the firewall's page changes the administrator and SNMP passwords, and keeps the old ones until the new ones are proven.
- Fix — SNMPv3 on a WatchGuard Firebox works. A Firebox offers only SHA-1 and DES, which Stratum could not speak, and the steps on the page asked for settings a Firebox does not have.
- Feature — Adding Cisco Meraki with the key of a full administrator now sets up syslog, SNMP and logging of connections at every chosen site with one click. Stratum lists what it will change first, reads it back, and puts the old settings back if Meraki saved something else.
- Feature — Stratum can turn on logging for the outbound rules of a Meraki firewall, so you see which connections the firewall allowed and which it blocked. This had to be done by hand in the Meraki dashboard.
- Feature — Access on a Meraki firewall lets Stratum replace your API key with one that only Stratum knows, and change it and the SNMP password later with one click. The old key stays in use until Meraki accepts the new one everywhere.
- API and data — See the three entries below. New here: a Meraki key that is on its way (`managed_logins.pending`) is among the secrets that `site_documentation.py` keeps out of a document. `connector_web.config` says off for a relay that is not in the database. The page's own TLS key lies in `page-tls/key.pem`, also on a relay with a TPM: it opens nothing at Stratum, and `test_connector_keys.py` now checks that it is not the relay's identity and that only the relay may read it. No signed file changed.
- Migrations — 194 (`firewall_accounts`), 195 (`managed_logins`), 196 (`connector_web`, `connector_web_grants`).
- Watch — Docker relays keep the page on TCP 447 closed until `claude/relay-install-parity` is signed and released. Nothing was tried on a real relay, Firebox or Meraki.
- Next — `claude/relay-install-parity` after Sam's signature, then the one-step setup for every firewall.

## 2026-12-29 · Claude · Meraki set up and looked after by Stratum

- Branch `claude/meraki-managed` · base `01e4020` (main) · tip is the commit adding this entry. sam wants to give Stratum the administrator's access once, and Stratum does the rest and manages the credentials.
- Feature — Adding Cisco Meraki with the key of a full administrator now sets up syslog, SNMP and logging of connections at every chosen site with one click. Stratum lists what it will change first, reads it back, and puts the old settings back if Meraki saved something else.
- Feature — Stratum can turn on logging for the outbound rules of a Meraki firewall, so you see which connections the firewall allowed and which it blocked. This had to be done by hand in the Meraki dashboard.
- Feature — Access on a Meraki firewall lets Stratum replace your API key with one that only Stratum knows, and change it and the SNMP password later with one click. The old key stays in use until Meraki accepts the new one everywhere.
- API and data — `POST /meraki/networks/{uid}/reporting` takes `rules` (default true) and its plan has `rules`. New: `GET` and `POST /meraki/networks/{uid}/access` (`what`: `key` or `snmp`, `revoke`). A typed key replaces the read-only one through `/key` unless the administrator unticks it. sam chose on 2026-12-29 to keep a full administrator's key, encrypted. Every change needs an administrator of the whole organization, Device writes on and approvals off. New module `meraki_access.py`; `run_due` runs in `threat_feeds.worker`.
- Migrations — 195 (`managed_logins`). 190 to 193 are `claude/flare-next`, 194 is `claude/watchguard-setup`.
- Checks — Full suite on SQLite: 4,336 passed, 43 skipped, 1 failed (`test_product_name.py`, wording of docs/meraki.md, fixed and passed after). After the last wording and formatting changes: `test_meraki_networks.py`, `test_flare_meraki.py`, `test_product_name.py` on SQLite, the first two on PostgreSQL, and `tests/meraki_app.py` in Chromium on desktop and phone widths.
- Watch — Checked against a simulated dashboard only. Not tried on a real Meraki: whether a new key works within the five minutes Meraki names, and whether a read-only administrator may make one. No signed file changed.
- Next — "Make adding any firewall one step" builds on this branch. Try it on one real Meraki organization.

## 2026-12-29 · Claude · WatchGuard Firebox: set up by Stratum, with passwords it manages

- Branch `claude/watchguard-setup` · base `01e4020` (main) · tip is the commit adding this entry. Sam asked that adding a WatchGuard takes the admin sign-in, sets up syslog and SNMP, and that Stratum manages the credentials.
- Feature — Add a WatchGuard Firebox with its admin sign-in: Stratum shows every change first, then makes its own administrator, sets up SNMP, a policy for it and logging to the Stratum Relay, and tests SNMP. The sign-in you give is not stored.
- Feature — Stratum manages the passwords of a Firebox it set up. Access Stratum manages on the firewall's page changes the administrator and SNMP passwords, and keeps the old ones until the new ones are proven.
- Fix — SNMPv3 on a WatchGuard Firebox works. A Firebox offers only SHA-1 and DES, which Stratum could not speak, and the steps on the page asked for settings a Firebox does not have.
- API and data — `GET /watchguard-setup?site=`, `POST /watchguard-setup/check`, `POST /watchguard-setup`, `GET` and `POST /devices/{id}/managed-passwords` (`rotate`, `settle`), `GET /watchguard_setup.js`. Jobs `watchguard-*` ride on `fortigate_setup.run`, up to 82 seconds. `remote_results.SetupLine` gains the parts `account` and `policy` and the state `choose`. An SNMP user name takes `;auth=sha;priv=des`. The server signs in over the relay's tunnel, so a relay gets no password. No signed file changed.
- Migrations — 194 (`firewall_accounts`).
- Checks — `test_watchguard_setup.py` with a Firebox simulated over real SSH and SNMP, one test through a real Stratum Relay, 5 of its server tests, `test_offboard.py` and `test_site_documentation.py` also on PostgreSQL 16. `tests/watchguard_setup_app.py` in Chromium, wide and at 390 px. Full suite on SQLite in four parts: 4,359 passed, 43 skipped, 0 failed. Not run: the Docker images.
- Watch — Not tried on a real Firebox. WatchGuard's reference does not show what `show` commands print, so the reading of users, syslog servers and policies is lenient and guessed. Syslog goes to UDP 514 only. A Firebox managed in WatchGuard Cloud is not detected.
- Next — Try it on a spare Firebox.

## 2026-12-29 · Claude · The relay's own page at the site, on TCP 447

- Branch `claude/relay-web-page` · base `01e4020` (main) · tip is the commit adding this entry. Sam asked for a web page on the relays installed on site, on port 447, with basic settings, opened with the site administrator's sign-in or with credentials that somebody can reveal and that change every 12 hours, and the same on the ISO, Ubuntu and Windows.
- Feature — Every Stratum Relay has its own page at its site, at https://its-address:447: whether it reaches Stratum, a connection test that says which step fails, a proxy setting, its log, and a restart.
- Feature — An administrator of the site signs in at a relay's page with their Stratum account. The password is typed at Stratum only and never reaches the relay.
- Feature — Each relay has its own sign-in for its page, shown under Relays › the relay › Its own page at the site. Its password changes every 12 hours, works while the relay cannot reach Stratum, and can be changed at once.
- Feature — Sign-ins, changes and restarts made at a relay's page appear in the relay's history and in the audit log. The page can be turned off for each relay.
- API and data — `GET`/`POST /connectors/{id}/page/sign-in`, `POST /connectors/{id}/page/reveal`, `/page/renew`, `/page`; `GET /connectors/{id}/health` gains `web`. The relay's settings gain `web` (fingerprints of 62 passwords, never a password), an exchange carries `web` both ways. New: `connector_web.py`, `connector_web.js`; the relay's half is `feed_serve.Page`, because a release may hold 32 files at most for launchers from before 2026-12-26. `connector.py`: `PageHost`, `Watch.start_again`. Relay state: `page-tls/`, `page-settings.json`. No signed file changed.
- Migrations — 196 (`connector_web`, `connector_web_grants`). 190–195 are taken by other branches.
- Checks — `test_connector_web.py`: 24 passed on SQLite and on PostgreSQL. With it `test_connector_updates.py`, `test_deploy.py`, `test_firewall_feeds.py`, `test_connector_self.py`, `test_product_name.py`, `test_connector_removal.py`, `test_app.py`, `test_connectors.py`, `test_connector_reliability.py` on SQLite. Both pages in Chrome, the relay's also at 390 pixels.
- Watch — First port a relay listens on for people. In a Docker install the page stays closed until the install publishes 447 (`claude/relay-install-parity`, which needs Sam's signature), and there the computer's firewall does not filter the port: the relay's own check for a private address is the limit. The certificate is self-made: the first visit depends on comparing the fingerprint. Not run on a real relay or through a published port.
- Next — Merge `claude/relay-install-parity` after Sam signed it, then try the page on a box, an Ubuntu and a Windows install. Changing the box's network address from the page would need a new order to the signed box guard.

## 2026-12-29 · Claude · Stratum Flare: what a scan tried, incidents, trial and monthly report

- Branch `claude/flare-next` · on `claude/flare-unifi-watchguard` 9c8e85a, then merged with main 01e4020 · tip is the merge commit. Sam asked what a port scan tried, and said yes to five additions.
- Feature — Click an address in Stratum Flare to see what it tried: the ports and their usual service, which of your addresses, when, and whether anything got through.
- Feature — A device inside that tries to reach an address on Stratum Flare's list is an incident with the name of the device.
- Feature — Stratum opens an incident when a firewall stops reading the Stratum Flare list, or when its block rule is turned off or gone.
- Feature — The threat level in Stratum Flare also counts whether an address attacked or guessed passwords, and whether other threat lists name it.
- Feature — A site can begin Stratum Flare with a trial of 7 days that blocks nothing and shows what would have been blocked. Sites that block today go on.
- Feature — A monthly PDF about Stratum Flare: how many attackers were blocked, and which ones other clients caught first, without naming them.
- API and data — `GET /flare` gains `inside`, `missing` and `trial` for each site; `GET /flare/address` gains `tried` and `lists`; `POST /flare/site` takes `trial`; `POST /flare/intended`; `POST /plugins` takes `trial`; `POST /reports` takes `kind`, the schedule takes `flare`. Migrations 190 `flare_guard`, 191 `flare_grades`, 192 `flare_sites.trial`, 193 `reports.kind` and the monthly schedule. Hits are kept for 65 days, before 30. The poll of a Palo Alto with an API key asks for two rules by name every half hour (`_flare_rules`; `_flare` is the answer of a UniFi console), so `drivers.py`, `flare_paloalto.py` and `remote_results.py` changed.
- Checks — Before UniFi and WatchGuard came in: full suite on SQLite: 4,307 passed, 43 skipped, and one error while a test cleaned up its temporary folder (`test_connector_link_faults.py`, not touched here; the file passed three times when run again). PostgreSQL, only Flare, plugins, threat and firewall lists, incidents, reports, VPN clients and firewall rules: 327 passed. Page checked in Chromium.
- Checks — With them: full suite on SQLite 4,348 passed, 43 skipped, and again one error while a test that passed deleted its temporary folder, this time in `test_hardening.py` ("Directory not empty"). The cause is not known: nothing here starts a thread. PostgreSQL, the same files as above: 368 passed. `tests/flare_app.py` and `tests/flare_unifi_app.py` in Chromium.
- Watch — `drivers.py` is in the release that relays fetch by themselves, so every relay takes one update. The signed installers do not change. An address that guessed passwords at one site is now medium, before low. A site set to medium and high blocks it from then on.
- Next — Try it on a real Palo Alto, MX and UniFi gateway.

## 2026-12-30 · Claude · Sign the installers 2026.12.29.21

- Branch `claude/relay-install-parity` · base `57d5dfa` · tip is the commit adding this entry. Sam signed on 2026-12-30 (UTC).
- How — Both MSIs built on Sam's computer from `57d5dfa` in the clean build environment, and the publisher's signature in `outer-windows.json`, `outer-docker.json` and `outer-native.json`. The Docker and Linux archives are those of `57d5dfa`.
- API and data: none. Migrations: none.
- Checks — `outer_build.py check`: signed and current. The modules in both MSIs match the commit, upgrade code and product names are unchanged, the firewall rule for TCP 447 is in both, `verify_tray.py` and the secret scan on both. `test_outer_build.py` on Windows.
- Watch — Not tested: these MSIs on a computer, TCP 447 on a real relay, or an automatic update to them. The MSIs now also carry `flare*` and `connector_hub`, through `threat_feeds`; a later build could leave them out.
- Next — Merge to main.

## 2026-12-29 · Claude · Docker and Linux installs 2026.12.29.21: the box's network from the relay's page

- Branch `claude/relay-install-parity` · on top of `3be7fd7` · tip is the commit adding this entry. Carries `e863a9f` of `claude/relay-box-network` (box_screen.py reads `network-request.json`, see that commit).
- Fix — A folder where the relay's restart request belongs no longer stops the security check of a relay from the installer.
- How — `box_guard.asked()` looks at the kind of file before it opens it as one. `DOCKER` in `outer_version.py` and `VERSION` in `outer_linux.py` are 2026.12.29.21 and both archives are rebuilt. `WINDOWS` is 2026.12.29.21 too, so that one number names all three.
- API and data — none. Migrations: none.
- Checks — `test_box.py`, `test_box_screen.py`, `test_site_install.py` pass; `test_outer_build.py` fails only on the three signatures.
- Watch — `outer_version.py` is an input of the Windows installers too, so MSIs built from `3be7fd7` do not match this commit: build them again from this one, or sign 2026.12.29.20 at `3be7fd7` first and this one afterwards. Nothing is signed.

## 2026-12-29 · Claude · One relay from every installer, and TCP 447 for its web page

- Branch `claude/relay-install-parity` · base `01e4020` (main) · tip is the commit adding this entry.
- Feature — A Stratum Relay you install on your own Ubuntu or other Linux server now allows the same as one from the installer: packet capture, intrusion detection (in Docker, from 4 GB of memory), decoys and DNS blocking. Nothing opens until you turn it on in Stratum. Where the server already uses TCP 23, 80, 445 or port 53, decoys or DNS blocking stay off.
- Feature — The installer for a mini PC or a virtual machine is the recommended way in Sites › Stratum Relays and opens first. The guide lists what each way to install does and what Windows cannot do.
- Feature — Every install opens TCP 447 for the relay's own web page, for the site's own networks only. Relays in Docker get it with the update of their install, when the port is free.
- How — `install-site.sh`: `NEW_INSTALL` (no `.env` yet) sets the defaults before the `STRATUM_CAPTURE`/`IDS`/`DECOYS`/`DNS` cases, and stores `WEB_PUBLISH=0.0.0.0:447`. `compose.connector.yaml`: port `${WEB_PUBLISH:-127.0.0.1:}:8447/tcp` and `CONNECTOR_WEB_PUBLISHED`. `site-update.sh` `web_port` (every run, once) adds `WEB_PUBLISH` to an older `.env`. `site-firewall.sh`: 447/tcp from the site's networks for the Linux service. `windows/site_firewall.py`: rule `Web`. The page itself is on `claude/relay-web-page` (`feed_serve.py`), which changes no signed file.
- API and data — none. Migrations: none.
- Checks — `test_site_install.py`, `test_site_firewall.py`, `test_box.py`, `test_box_image.py`, `test_outer_update.py` pass; `test_outer_build.py` fails only on the three signatures. `tests/connector_stock.cjs` passes, and the window was looked at in a browser. `outer_build.py build docker` and `build native` are done for 2026.12.29.20.
- Watch — Not signed: Sam builds the MSIs (`python windows/build.py`) and signs (`python outer_build.py sign windows docker native`). Not run on a real relay: the page on 447 (it is on the other branch), and `web_port` with a real Docker. Docker Desktop on Windows (`site-update.ps1`) does not publish 447 yet. Installs from before keep their choices for capture, decoys and DNS.
- Next — Merge together with `claude/relay-web-page`, then one install from the ISO and one on Ubuntu with the page open.

## 2026-12-29 · Claude · Combined release: Stratum Flare for UniFi and WatchGuard

- Branch `claude/release-1229i` · base `83a0e9f` (main) · tip is the commit adding this entry. Joins `claude/flare-unifi-watchguard` at `9c8e85a`.
- Feature — Stratum can set up Stratum Flare on a UniFi gateway for you: it shows every change first, then adds an address list and policies that block inbound, outbound and at the gateway itself, and keeps the list up to date. It can remove everything again.
- Feature — On a UniFi controller with several UniFi sites, Stratum Flare is set up for each site by itself, with that site's own addresses. Turning it off at a site takes its policies and list out of that site's UniFi gateway.
- Feature — Security › Flare has the steps for a WatchGuard Firebox with Fireware 2026.4 or later: it reads the list every 20 minutes and blocks these addresses in both directions.
- Feature — UniFi gateways and WatchGuard Fireboxes report port scans to Stratum Flare from their logs. Stratum now reads the log format of UniFi Network 9.3 and later.
- API and data — See the two entries below. New here: `flare_unifi.record` keeps an outcome from a relay only when it has the right shape. `test_box.py` puts the umask back that `box_guard.main()` sets, which made `test_log_destinations.py` fail in some orders. No signed file changed.
- Migrations — 183 (`flare_unifi`).
- Watch — Not tried on a real UniFi gateway or Firebox.
- Next — `claude/flare-next`, after it has merged this.

## 2026-12-29 · Claude · Stratum Flare on UniFi: one UniFi site at a time

- Branch `claude/flare-unifi-watchguard` · base `83a0e9f` (`claude/flare-paloalto`), merged · tip is the merge commit. Sam wants everything about Flare to belong to one site, so that nothing at one site changes another.
- Feature — On a UniFi controller with several UniFi sites, Stratum Flare is set up for each site by itself, with that site's own addresses. You choose the UniFi site where it is not clear which one is meant.
- Feature — Turning Stratum Flare off at a site takes its policies and list out of that site's UniFi gateway.
- API and data — `POST /flare/firewall` takes `site` and `place` (the id of a UniFi site) and can answer `places` to choose from; approving a UniFi review needs `place`. `remote_results.Check` gains `places`. A poll carries `flare` for one UniFi site. `POST /sites/remove` refuses while the site's list is in a gateway. Migration 183 changed before its release: `flare_unifi` has a row for each UniFi site. A database that ran the old 183 (branch tests only) needs a new start. No signed file changed.
- Checks — After the merge with `83a0e9f` (`claude/flare-paloalto`): full suite on SQLite in four parts, 4,321 passed, 43 skipped, 0 failed. PostgreSQL: `test_flare_unifi.py`, `test_flare_sites.py`, `test_flare_known.py`, 47 passed. `tests/flare_unifi_app.py` and `tests/flare_app.py` in Chromium.
- Watch — Writes are hourly at most, and a refusal by UniFi (HTTP 4xx) stops them until an administrator confirms again. No source has a lower limit for small gateways, so every model gets 500 addresses. Still not tried on a real UniFi gateway.
- Next — Try it on a real UniFi gateway. Release after `claude/flare-paloalto`.

## 2026-12-29 · Claude · Stratum Flare on UniFi gateways and WatchGuard Fireboxes

- Branch `claude/flare-unifi-watchguard` · base `7a672db` (`claude/flare-paloalto`) · tip is the commit adding this entry. Sam asked for WatchGuard and UniFi in Stratum Flare.
- Feature — Stratum can set up Stratum Flare on a UniFi gateway for you: it shows every change first, then adds an address list and policies that block inbound, outbound and at the gateway itself, and keeps the list up to date. UniFi's own way to read a list does that once a day at best. It can remove everything again.
- Feature — Security › Flare has the steps for a WatchGuard Firebox with Fireware 2026.4 or later: it reads the list every 20 minutes and blocks these addresses in both directions.
- Feature — UniFi gateways and WatchGuard Fireboxes report port scans to Stratum Flare from their logs. Stratum now reads the log format of UniFi Network 9.3 and later.
- API and data — `POST /flare/firewall` takes a UniFi controller; `GET /flare` names `unifi` per site. Jobs `unifi-read` and `unifi-apply` ride on `fortigate_setup.run`; a poll of a controller can carry `flare` and answer `_flare`. Migrations: 183 (`flare_unifi`). 182 is left for the Flare thread. No signed file changed.
- Checks — Full suite on SQLite in four parts: 4,291 passed, 43 skipped. PostgreSQL: `test_flare.py`, `test_flare_hits.py`, `test_flare_meraki.py`, `test_flare_unifi.py`, `test_flare_logs.py`. `tests/flare_app.py` and `tests/flare_unifi_app.py` in Chromium.
- Watch — New standing permission: after one confirmation for each controller, Stratum writes the addresses in its own list by itself, only while changes are allowed on that controller. Nothing was tried on a real UniFi gateway or Firebox: the simulated console follows Ubiquiti's published API document of Network 11.0.97. Not known: how many addresses a list takes, and how a gateway without zones answers. The log lines come from others' published samples and WatchGuard's log catalog.
- Next — Try both on real firewalls. Merge after `claude/flare-paloalto`.

## 2026-12-29 · Claude · Stratum Flare for each site by itself, and its address database

- Branch `claude/flare-paloalto` · on the entry below · tip is the commit adding this entry. Sam asked that turning Flare on at one site never reaches the rest of the organization, for a central database with threat levels, a 30-day expiry, and a light load on a Meraki MX.
- Fix — The Add window of a plugin no longer has Every site selected beforehand. Stratum Flare is now chosen for each site by itself, and a new site does not get it.
- Fix — A site where Stratum Flare is turned off sends its firewall an empty list, so the firewall stops blocking instead of keeping its last copy.
- Feature — Each site has its own Stratum Flare settings: from which threat level its firewall blocks, and after how many days an address leaves its list. The page marks sites that got Flare through Every site.
- Feature — Stratum Flare keeps one address database for all clients, with a threat level: high when 3 or more sites saw an address, medium at 2, low at 1. Search it under Security › Flare.
- Feature — An address stays on the list until no firewall saw it for 30 days. It was 2 days for scanners and 7 for attackers.
- Feature — Stratum Flare writes at most 100, 250 or 500 addresses to a Meraki MX, by its model and with your own rules counted, once an hour at most, and stops when Meraki refuses.
- API and data — `GET /flare/known`, `POST /flare/site`; `GET /flare` gains `levels`, a `level` for each address, and `level`, `days`, `blocks` and `unchosen` for each site; `total` counts what the shown sites block. `POST /plugins` refuses `everywhere` for Flare. Migration 182: `flare_known`, `flare_sites`, `flare_reports.seen`; it turns Flare's "every site" into rows for the sites of now. No signed file changed.
- Checks — Full suite on SQLite: 4,282 passed, 43 skipped, 0 failed. PostgreSQL: the Flare, plugin, threat list, firewall list and incident tests, 152 passed, 0 failed. The page in Chromium (`tests/flare_app.py`), also at 390 pixels.
- Watch — A blocked try keeps an address on the list, so a wrong entry that keeps trying stays until somebody takes it off. Cisco documents no limit for an MX: 100, 250 and 500 are ours.
- Next — Nothing here was tried on a real MX or Palo Alto.

## 2026-12-29 · Claude · Stratum Flare on a Palo Alto and a Meraki MX

- Branch `claude/flare-paloalto` · base `claude/flare-hits` · tip is the commit adding this entry. Sam asked for the FortiGate setup on a Palo Alto, and for Meraki in some way.
- Feature — Stratum can set up Stratum Flare on a Palo Alto for you: it shows every change first, then adds the list and rules that block inbound and outbound, and commits. It does not start while somebody else's changes wait for a commit, and it can remove everything again.
- Feature — Stratum Flare on a Meraki MX: Stratum writes the addresses into the MX's outbound rules and keeps them up to date. Outbound only; inbound is not blocked there.
- API and data — `POST /flare/firewall` for every make replaces `POST /flare/fortigate`; `GET /flare` names `firewalls` and `meraki` per site instead of `fortigates`. Jobs `paloalto-read`, `paloalto-apply` and `paloalto-watch` ride on `fortigate_setup.run`; `remote_results.Check` gains `job`. `drivers.Xml` keeps the opening tag. Migrations: 181 (`flare_meraki`). No signed file changed; Stratum Relays need this version for a Palo Alto and say so until then.
- Checks — `test_flare*.py` on SQLite and PostgreSQL, `test_meraki_networks.py`, and `tests/flare_app.py` in Chromium, against simulated firewalls. The full suite runs with the entry above.
- Watch — New standing permission: after one confirmation for each MX, Stratum writes its outbound rules by itself. A key that may write can be stored for it, encrypted. Nothing was tried on a real Palo Alto or MX. Unknown on a real Palo Alto: whether pending changes read "no" again after Stratum took its own back.
- Next — Try both on real firewalls. Panorama and several virtual systems use the steps by hand.

## 2026-12-29 · Claude · Stratum Flare: hits and false positives

- Branch `claude/flare-hits` · base `40ab254` (main, 2026.12.29.8) · tip is the commit adding this entry. Sam asked for a hit rate, fewer false positives and a way to remove an address.
- Feature — Security › Flare shows the hits on the list: for each address how many connections were blocked inbound and outbound, how many got through, at which sites and when. Click an address for its history.
- Feature — Take an address off Stratum Flare's list with False positive. It leaves every firewall with the next update and does not come back by itself.
- Fix — Stratum Flare no longer takes a mail program that looks for its server for a port scan, and never lists Microsoft 365 or Google's own services. A service your devices used before a weekend still counts as in use.
- API and data — `GET /flare` gains `days`, `hits`, `removed` and `may_remove`; `GET /flare/address`; `POST /flare/false` (organization administrators for their own reports, platform administrators for everybody). **Never list** on the page gave way to **False positive**; the allowlist of Threat intelligence works as before. Migrations: 180 (`flare_hits`, `flare_false`, `flare_reports.listed`). No signed file changed.
- Checks — Full suite on SQLite, run in two halves because the first was stopped by its time limit: every one of the 4,275 tests ran and none failed. PostgreSQL: the tests of Flare. `tests/flare_app.py` in Chromium. A round over a million log rows takes 1.5 seconds more.
- Watch — Hits come from firewall logs: a rule that does not log its denials shows none. Addresses listed before this update count from their last report.
- Next — Palo Alto (`claude/flare-paloalto`), then outbound blocking on a Meraki MX.

## 2026-12-29 · Claude · Combined release: Stratum Flare on a FortiGate, and without a relay

- Branch `claude/release-1229f` · base `4fb87f0` (main, 2026.12.29.7) with `claude/flare-fortigate` · tip is the commit adding this entry. Merged on Sam's words of 2026-12-29. The entry below describes it.
- Feature — Stratum Flare works at sites without a Stratum Relay: the firewall reads the list straight from Stratum, at a secret address made for that site under Security › Flare.
- Feature — Stratum can set up Stratum Flare on a FortiGate for you: it shows every change first, then adds the list and rules that block inbound, outbound and at the FortiGate itself. It can remove them too.
- How — `rename_connectors.py` leaves every "external connector" alone: that is FortiGate's own word, and two messages had it replaced.
- Migrations: 179. No signed file changed.
- Watch — Not tried on a real FortiGate.

## 2026-12-29 · Claude · Stratum Flare on a FortiGate, and without a Stratum Relay

- Branch `claude/flare-fortigate` · base `19408d4` (`claude/stratum-flare`) · tip is the commit adding this entry. Sam asked that connectors publish the list or that firewalls pull it from Stratum.
- Feature — Stratum Flare works at sites without a Stratum Relay: the firewall reads the list straight from Stratum, at a secret address made for that site under Security › Flare.
- Feature — Stratum can set up Stratum Flare on a FortiGate for you: it shows every change first, then adds the list and rules that block inbound, outbound and at the FortiGate itself. It can remove them too.
- API and data — `POST /flare/fortigate` (`flare_fortigate.py`, over `fortigate_setup.run`), `POST /flare/link` (administrators), `GET /stratum/flare/{secret}/flare.txt` without a sign-in (`flare_link.py`); `GET /flare` gains `direct` and `link` per site. Migrations: 179 (`flare_links`). Nothing signed changed.
- Checks — Full suite on SQLite in four parts: 4,077 passed, 43 skipped; two in `test_cloudflare_access.py` (`not_yet_valid`) count 10 minutes from the collection of the tests, so they fail in a longer run, and passed alone. PostgreSQL: `test_flare_link`, `test_flare_fortigate`. `tests/flare_app.py` in Chromium. The FortiGate is a simulation; not tried: a real firewall, Cloudflare in front.
- Watch — A new page that answers without a sign-in, under `/stratum/`, so past Cloudflare Access. The secret is in the path: a proxy in front of Stratum may log it. An older Stratum Relay answers the new FortiGate job with a read-only plan of another setup, which the server recognizes.
- Next — Try both on a real FortiGate. Which profile group the external threat feed belongs to (System or Security Fabric) is not confirmed, so `rights()` asks for both.

## 2026-12-29 · Claude · Combined release: restart a whole Stratum Relay, with the signed installers

- Branch `claude/release-1229e` · base `4526a6f` (2026.12.29.6) with `claude/relay-machine-reboot` at `47b84d8` · tip is the commit adding this entry. Sam signed and asked for the merge on 2026-12-29. The entries below describe it.
- Feature — A Stratum Relay or Stratum VRelay installed from Stratum's own image can restart completely, with its operating system, from its page in Stratum.
- Feature — The Logs tab also shows the warnings and errors of the relay's own computer: hardware, network, Docker and system services, also from before a crash.
- Migrations: none. The signed files are those of `47b84d8`, unchanged: installs 2026.12.29.6 for Windows, Docker and Linux.
- Watch — No real relay has taken these installers or restarted this way yet.

## 2026-12-29 · Claude · Combined release: Stratum Flare, lookalike domains and unusual behavior

- Branch `claude/release-1229d` · base `44faf7e` (main, 2026.12.29.5) with `claude/unusual-behavior`, `claude/lookalike-domains` and `claude/stratum-flare` · tip is the commit adding this entry. Merged on Sam's words of 2026-12-29. The entries below describe each part.
- Feature — New plugin Stratum Flare (Relays › Plugins): when one firewall sees an internet address scan or attack, every firewall with Flare gets that address and can block it, at every client. Nobody sees whose firewall reported it.
- Feature — Security › Flare shows who is on the list and why, what your own firewalls reported, and the steps to let a FortiGate, a Palo Alto or another firewall read the list.
- Feature — Security › Threat intelligence watches for lookalikes of a client's domains, such as example-login.com for example.com. Stratum finds them in the public certificate records, often before the first phishing mail, shows why each one was picked, and sends an alert for the serious ones. Add the client's domains there to start. No watched domain is sent to anybody.
- Feature — Stratum learns what each device usually does on the network and flags what it never did before: a camera that uploads gigabytes at night, a PC that contacts a hundred others, or a printer that starts to use Remote Desktop. See Security › Suspicious clients, with a chart of the two weeks before. Learning takes a week, and Mark as expected teaches Stratum that something is normal.
- Feature — A new alert, Unusual behavior of a device, and a sensitivity for each site: Off, Low, Normal or High. Turn the alert on under Alerts.
- Fix — Long connections in FortiGate logs were counted again with every interim report, so their traffic looked larger than it was. Each report now counts only what was new.
- Migrations: 174, 177 and 178. No signed file changed.
- Watch — Not tried with a real firewall. The server needs outbound HTTPS to www.gstatic.com and the certificate logs for lookalike domains.

## 2026-12-29 · Claude · Stratum Flare

- Branch `claude/stratum-flare` · base `4a61cef` (main) · tip is the commit adding this entry. Sam asked for it on 2026-12-29.
- Feature — New plugin **Stratum Flare** (Relays › Plugins): when one firewall sees an internet address scan or attack, every firewall with Flare gets that address and can block it, at every client. Nobody sees whose firewall reported it.
- Feature — Security › Flare shows who is on the list and why, what your own firewalls reported, and the steps to let a FortiGate, a Palo Alto or another firewall read the list.
- API and data — `GET /flare` (administrators). List `flare` in `feed_serve.LISTS`, offered to a Stratum Relay only when its report `knows` it; `firewall_feeds.config` takes the connector's id. Palo Alto's own shares are now 25,000 bad addresses and 15,000 scanners, so that all three lists fit in 50,000. Migrations: 178 (`flare_reports`). Nothing signed changed.
- Checks — Full suite on SQLite in four parts: 4,055 passed, 43 skipped; 5 failures in `test_auto_quarantine.py` were a stand-in for `threat_feeds.load` without its new argument, corrected and passed; `test_tunnel.py::test_windows_app_pairs_and_connects_through_tunnel` could not remove its folder under load and passed alone. PostgreSQL: `test_flare`, `test_firewall_feeds`, `test_plugins`. `tests/flare_app.py` in Chromium. Not tried: a real firewall.
- Watch — Other branches hold 174 (`unusual-behavior`), 175 (`segmentation`), 176 (`relay-reboot-logs`) and 177 (`lookalike-domains`). `feed_serve.settings` refuses every list because of one unknown name: a further list has to go through `knows` as well.
- Next — A real firewall that logs what it denies, and one that reads the list.

## 2026-12-29 · Claude · Lookalike domains

- Branch `claude/lookalike-domains` · base `4a61cef` (main, 2026.12.29.4) · tip is the commit adding this entry. For `main` through the release thread.
- Feature — Security › Threat intelligence watches for lookalikes of a client's domains, such as example-login.com for example.com. Stratum finds them in the public certificate records, often before the first phishing mail, shows why each one was picked, and sends an alert for the serious ones. Add the client's domains there to start. No watched domain is sent to anybody.
- How — `ct_names.py` reads the names tiles (a Static CT extension, 6 KB per 256 certificates) of every log in Chrome's list that has them, from the end of the log on, with one lease for all workers. `lookalikes.py` compares each name. Without a watched domain nothing is read. `decoys._ways` takes the kind of alert.
- API and data: `GET /lookalikes`, `GET /lookalikes/summary`, `POST /lookalikes/watch`, `/remove`, `/decide`, alert kind `lookalike`. `STRATUM_CT`, `STRATUM_CT_CONTACT`, `STRATUM_CT_LIST_URL`. Rows `_ct_state` and `_ct_lease` in `threat_intel`.
- Migrations: 177 (`lookalike_watch`, `lookalike_found`). 174 to 176 belong to `claude/unusual-behavior`, `claude/segmentation` and `claude/relay-reboot-logs`.
- Checks — On this tree, full suite on SQLite in four parts at once: 4,063 passed, 43 skipped, 1 failed (`test_dns_block.py::test_it_goes_on_without_the_connector`, a DNS answer that timed out; not touched here, and the file passed five times on its own). `tests/lookalikes_app.py`, `tests/security_alerts_app.py` and `tests/firewall_feeds_app.py` in Chromium: 3 passed. PostgreSQL: `test_lookalikes.py` (19 passed), `test_decoys.py`, `test_security_alerts.py` and `test_threat_feeds.py` (47 passed), not the full suite. `ruff check .` clean, `outer_build.py check` signed and current. Live reads of Sycamore, Willow, Tuscolo and Gouda worked, for minutes only. Not run: the image build, `tests/menu.cjs`, `tests/browser.cjs`.
- Watch — Geomys and IPng slow down readers without `STRATUM_CT_CONTACT`. A certificate written only to logs without names tiles is missed.
- Next — Look at the page after some days of reading. Ideas: tell when a client looked up a lookalike (`dns_lookups`), and how old its registration is.

## 2026-12-29 · Claude · Unusual behavior of devices

- Branch `claude/unusual-behavior` · base `bfc4042` (main, 2026.12.29.3), with main `4a61cef` merged in · tip is the commit adding this entry. Sam asked for it and for the merge to main on 2026-12-29.
- Feature — Stratum learns what each device usually does on the network and flags what it never did before: a camera that uploads gigabytes at night, a PC that contacts a hundred others, or a printer that starts to use Remote Desktop. See Security › Suspicious clients, with a chart of the two weeks before. Learning takes a week, and Mark as expected teaches Stratum that something is normal.
- Feature — A new alert, Unusual behavior of a device, and a sensitivity for each site: Off, Low, Normal or High. Turn the alert on under Alerts.
- Fix — Long connections in FortiGate logs were counted again with every interim report, so their traffic looked larger than it was. Each report now counts only what was new.
- API and data — `GET /behavior`, `GET /behavior/chart`, `POST /behavior/settings`; four `unusual_*` rules in `GET /suspicious` with `chart`; alert kind and incident source `behavior`; history kind `behavior` (30 or 60 days). `firewall_logs` stores `sent` beside `bytes` (0 with bytes above 0: the log does not say the direction). `behavior_hours`, `behavior_services` and `behavior_turns` are not mirrored to the fallback server.
- Migrations — 174 (`firewall_flows.sent`, `behavior_hours`, `behavior_services`, `behavior_findings`, `behavior_sites`, `behavior_turns`).
- Checks — `test_behavior.py` (36), `tests/behavior_app.py`, `tests/security_alerts_app.py` and `tests/detection_app.py` in Chromium, the offline demo, ruff, `node --check`, mypy without a finding in `behavior.py`. Full suites: SQLite 4,036 passed, 43 skipped (before the last edits to `behavior.py`, `behavior.js` and `demo.js`; 147 tests around them passed again after). PostgreSQL on the final code 4,051 passed, 2 failed: `test_cloudflare_access.py::test_refused_tokens` builds its "not yet valid" times when tests are collected, 10 minutes ahead, so it fails in a run that reaches it later. Both pass alone, here and on `bfc4042`. Simulation: 28 days of 200 devices, 400,000 rows, 0.2 s a turn, 38 findings in 20 days, 2 of them the planted attacks and 36 files larger than ever.
- Next — Read the first weeks of a real site: how many findings, and which were worth it. The amounts are in `LEVELS` in `behavior.py`.
- Watch — Not tested with a real firewall or flow exporter. FortiOS lines with id 0000000020 count their `sentdelta`; without it they count nothing until the session ends. A release whose closing line leaves the deltas out after interim lines that had them would count those bytes twice. PAN-OS interim ("alive") traffic logs were not checked. Automatic quarantine leaves these signals alone on purpose.

## 2026-12-29 · Claude · Sign the installers 2026.12.29.6

- Branch `claude/relay-machine-reboot` · base `d7595ca` · tip is the commit adding this entry. Sam signed on 2026-12-29.
- How — Both MSIs built on Sam's computer from `d7595ca` in the clean build environment, and the publisher's signature in `outer-windows.json`, `outer-docker.json` and `outer-native.json`. The Docker and Linux archives are those of `d7595ca`.
- API and data: none. Migrations: none.
- Checks — `outer_build.py check`: signed and current. The modules in both MSIs match the commit, upgrade code and product names are unchanged, `verify_tray.py` and the secret scan on both. `test_outer_build.py` on Windows.
- Watch — Not tested: these MSIs on a computer, or an automatic update to them.
- Next — Merge to main.

## 2026-12-29 · Claude · Restart a whole Stratum Relay, waiting for the signature

- Branch `claude/relay-machine-reboot` · base `44faf7e` (main, 2026.12.29.5) · tip is the commit adding this entry. **Do not merge before Sam has signed.**
- Feature — A Stratum Relay or Stratum VRelay installed from Stratum's own image can restart completely, with its operating system, from its page in Stratum.
- Feature — The Logs tab also shows the warnings and errors of the relay's own computer: hardware, network, Docker and system services, also from before a crash.
- How — `box_guard.py` reads the connector's `reboot-request.json` as untrusted input and runs `systemctl reboot`: once per order, at most 10 minutes old, at most once in 10 minutes, not during setup or updates, and only on a managed box. It writes the order down first. It also writes `updater/box-log.json`.
- API and data: none. Migrations: none.
- Install versions 2026.12.29.6 for Docker, Linux and Windows. Only the Docker files changed, but all three share `outer_version.py`. The Docker and Linux archives are built. Open: `python windows/build.py` and `python outer_build.py sign windows docker native` on Sam's computer.
- Checks — `test_box.py`, `test_box_image.py` and `test_box_screen.py`: 89 passed, 3 skipped. The guard ran as root in a container without systemd: it took the order once and reported that the restart failed. `outer_build.py check` names only the missing signatures and the Windows build, so `test_outer_build.py` fails until then.
- Watch — No real relay or virtual machine has restarted this way yet. If other site modules reach main first, build both archives again before signing.
- Next — Sam builds and signs. Then one restart of a VRelay from the page.

## 2026-12-29 · Claude · Combined release: segmentation check, relay restart, logs and removal

- Branch `claude/release-1229c` · base `4a61cef` (main, 2026.12.29.4) with `claude/segmentation` and `claude/relay-reboot-logs` · tip is the commit adding this entry. Merged on Sam's words of 2026-12-29. The entries below describe each part.
- Feature — Restart a Stratum Relay whenever you want, from its own page. Stratum says first what stops meanwhile, and afterwards whether it came back.
- Feature — Every Stratum Relay has a Logs tab: what its software did, why a connection broke, which devices stopped answering, and its memory and disk over time. Lines from an outage or a crash arrive when it is connected again. Search it, show only warnings and errors, or download it.
- Feature — One Remove button for a Stratum Relay. It says first what the site loses, and then clears its access, status, log and open alerts. A lost or stolen one can be kept from ever joining again.
- Feature — Relays shows what is left to clean up: Stratum Relays that have been offline for 30 days, setup codes nobody used, and sites that wait for one. It also lists who removed which in the last 90 days.
- Feature — Security › Segmentation shows for each site whether guest, camera and phone networks can reach its servers. It compares the routing tables, FortiGate rules, access lists and the connections really in use, and says where it cannot tell.
- Feature — For each gap it writes the FortiGate rules or access list entries that close it. You choose which connections keep working, and add the lines to the device yourself.
- Fix — Alerts and status of a removed or replaced Stratum Relay stayed in Stratum.
- Fix — A Stratum Relay that did not confirm its removal stayed on the list. It is removed after 10 minutes now.
- Fix (tests) — `test_cloudflare_access.py` made its tokens "not yet valid" for ten minutes only, so a run that got there later failed.
- Migrations: 175 and 176. 174 is kept for `claude/unusual-behavior`; migrations are applied by name, so it can follow later. No signed file changed.
- Watch — Not tried on a real relay, FortiGate or switch. `claude/relay-machine-reboot` waits for Sam's signature.

## 2026-12-29 · Claude · Restart, logs and clean removal of a Stratum Relay

- Branch `claude/relay-reboot-logs` · base `bfc4042` (main) · tip is the commit adding this entry. Asked for by Sam on 2026-12-29.
- Feature — Restart a Stratum Relay whenever you want, from its own page. Stratum says first what stops meanwhile, and afterwards whether it came back.
- Feature — Every Stratum Relay has a Logs tab: what its software did, why a connection broke, which devices stopped answering, and its memory and disk over time. Lines from an outage or a crash arrive when it is connected again. Search it, show only warnings and errors, or download it.
- Feature — One Remove button for a Stratum Relay. It says first what the site loses, and then clears its access, status, log and open alerts. A lost or stolen one can be kept from ever joining again.
- Feature — Relays shows what is left to clean up: Stratum Relays that have been offline for 30 days, setup codes nobody used, and sites that wait for one. It also lists who removed which in the last 90 days.
- Fix — Alerts and status of a removed or replaced Stratum Relay stayed in Stratum.
- Fix — A Stratum Relay that did not confirm its removal stayed on the list. It is removed after 10 minutes now.
- How — The relay sends `self` with its messages and gets back what the server has and an order. `site_box.py` holds `Journal` (own log, two files of 1 MB, scrubbed) and `Power` (orders, written down before they run); a connector release may hold 32 files, so there is no new module there. `connector_self.py` stores, trims and shows the log and gives the orders. `connector_removal.py` is the one way out for revoke, forget, uninstall and swap.
- API and data — `GET /connectors/{uid}/removal`, `POST /connectors/{uid}/remove`, `POST /connectors/{uid}/restart`, `GET /connectors/{uid}/log`, `GET /connectors/{uid}/log/file`. `GET /connectors` adds `removed`, `waiting` and `old_after`.
- Migrations: 176 (`connector_self`, `connector_lines`, three columns on `site_connectors`).
- Checks — Whole suite on SQLite: 4,022 passed, 43 skipped, 2 failed, 1 error. The two failures were real and are fixed (the relay's log handler silenced its standard error; the audit words of a revoked relay had changed), and both pass now. The error is a race in the cleanup of `test_connector_link_faults.py` that did not come back in 5 runs. After the fixes: the files on relays, stock, removal, log, box and timeline on PostgreSQL, 119 passed, 2 skipped. In Chromium: `sensor_page`, `fleet`, `connector_stock`, `sensor_update` and `menu`. `outer_build.py check`: signed and current. The migration was renumbered from 173 to 176 after the whole run.
- Watch — No signed file changed, so no signature is needed. Restarting the whole computer is not offered until a Docker install with a newer `box_guard.py` is signed (`claude/relay-machine-reboot`). Not tested on a real relay. A relay shows its log and takes a restart after its next automatic code update.
- Next — `claude/relay-machine-reboot`, then Sam signs the Docker install.

## 2026-12-29 · Claude · Segmentation: can guests, cameras and phones reach the servers

- Branch `claude/segmentation` · base `bfc4042` (main, 2026.12.29.3) · tip is the commit adding this entry. Asked for by sam on 2026-12-29, with the word to merge to main.
- Feature — Security › Segmentation shows for each site whether guest, camera and phone networks can reach its servers. It compares the routing tables, FortiGate rules, access lists and the connections really in use, and says where it cannot tell.
- Feature — For each gap it writes the FortiGate rules or access list entries that close it. You choose which connections keep working, and add the lines to the device yourself.
- How — `segmentation.py` follows the routing tables from the gateway of a network and passes every filter on the way. A rule it cannot fully compare never counts as a block. New rules go above the first one that lets through more than the network needs, so a narrow DNS rule stays in force. See [docs/segmentation.md](docs/segmentation.md).
- API and data — `GET /segmentation`, `/segmentation/summary`, `/segmentation/plan`, `POST /segmentation/role`, `/segmentation/accept`, all for administrators. `drivers.FortiRules` also reads the zones of a FortiGate; `remote_results.FirewallRules` has an optional `zones`, so an older Stratum Relay keeps working. Page `segmentation` in the Security menu after Exposure scan; nothing else moved.
- Migrations: 175 (`segment_roles`, `segment_accepted`).
- Checks — Whole suite on SQLite: 4,065 passed, 43 skipped, 1 failed (`test_relative_assets`, the list of page files), fixed and passed on its own after. PostgreSQL: `test_segmentation.py`, `test_firewall_rules.py` and `test_security_alerts.py` (162 passed), not the whole suite. The suggested FortiGate and IOS lines are read back into the check and close the gap. `tests/segmentation_app.py`, `tests/menu.cjs`, `tests/switch_face.cjs`, `tests/open_menus.cjs` in Chromium. `tests/browser.cjs` stops at line 335 (`#console-key`), and does the same on `bfc4042` without this change. ruff, and no new mypy errors.
- Watch — Not tried on a real FortiGate or switch: the shape of the zone answer, and the suggested lines pasted into a device. UniFi, Meraki and other firewalls show Not known. IPv4 only.
- Next — One look at a real site with a FortiGate, then correct the guessed purposes there.

## 2026-12-29 · Claude · Combined release: FortiGate and Meraki setup, livelier controls

- Branch `claude/release-1229b` · base `bfc4042` (main) with `claude/tactile-feedback`, `claude/fortigate-self-setup` and `claude/meraki-firewall-sites` · tip is the commit adding this entry. Merged on Sam's words of 2026-12-29. The entries below describe each part.
- Feature — Add device can set up a FortiGate for you. Paste one block of commands on the FortiGate and its API key in Stratum. Stratum shows what it will change, then turns on SNMP, sends the firewall's logs to the Stratum Relay and allows blocking clients at that firewall. If a step fails, it takes its changes back.
- Feature — Adding a FortiGate by hand now asks for its API key as well, next to SNMP and the syslog commands.
- Feature — Adding Cisco Meraki is one setup, the same for a site with only a firewall and for a whole stack: paste an API key, choose the sites, done. For the next site Stratum uses the key it already has.
- Feature — A Meraki firewall works without a Stratum Relay at the site. It is on Devices as a firewall, with its VPN tunnels, clients, VLANs and internet lines, and its intrusion and malware events are under Security › Firewall logs.
- Feature — The last step of the Meraki setup guides you through syslog and SNMP. Stratum shows what it will set, sets it in the Meraki dashboard and checks it, or gives you the exact values to enter yourself.
- Feature — Checkboxes draw their check, and settings that turn something on or off are switches with a spring now. Buttons give way more clearly when pressed, also in the phone app.
- Feature — With a mouse, a soft light follows the pointer along the borders of cards.
- Feature — The sign-in page shows only the animation and the form.
- Fix — A switch that saves at once goes back when the server refuses the change.
- Fix — The firewall cards of the Devices page no longer stay on screen when you open another page.
- How — In `enroll.js`, `offered(profile)` decides what Add device lists: guided profiles for administrators of every site, with `sites` also for those of one site, and `scoped` profiles only for those of one site.
- Migrations: 173. No signed file changed.
- Watch — Neither setup was tried on a real FortiGate or a real MX.

## 2026-12-29 · Claude · One Meraki setup for a firewall or a whole stack

- Branch `claude/meraki-firewall-sites` · base `bfc4042` (main) · tip is the commit adding this entry. Sam asked for it on 2026-12-29.
- Feature — Adding Cisco Meraki is one setup, the same for a site with only a firewall and for a whole stack: paste an API key, choose the sites, done. For the next site Stratum uses the key it already has.
- Feature — A Meraki firewall works without a Stratum Relay at the site. It is on Devices as a firewall, with its VPN tunnels, clients, VLANs and internet lines, and its intrusion and malware events are under Security › Firewall logs.
- Feature — The last step of the Meraki setup guides you through syslog and SNMP. Stratum shows what it will set, sets it in the Meraki dashboard and checks it, or gives you the exact values to enter yourself. SNMP adds the traffic of every interface of the firewall.
- Fix — The firewall cards of the Devices page no longer stay on screen when you open another page.
- API and data — `GET /meraki/keys`; `saved` on `POST /meraki/networks/discover` and `POST /meraki/networks`; `GET` and `POST /meraki/networks/{id}/reporting` (`meraki_reporting.py`). `firewalls` has `device`, `cloud` and `cloud_read`; an entry with `cloud=1` is never sent to a Stratum Relay. `drivers.SnmpFirewall.meraki` asks an MX only for the system group and IF-MIB. Browser: `isGateway`, `mxSnmp` and `isMxSnmp` in `app.js`.
- Migrations: 173.
- Checks — Full suite on SQLite: 4,024 passed, 43 skipped, 1 failed (`test_firewall_feeds.py::test_from_the_lists_to_the_firewall`, a connection closed while the feed server reloaded; the file passes on its own, not touched here). PostgreSQL: the Meraki, firewall log, VPN, offboarding and related files. `tests/meraki_app.py` in Chromium, desktop and phone widths. ruff.
- Watch — Only simulated Meraki answers so far. SNMP needs the Stratum Relay to have updated itself to this version. "One whole organization" is now offered only to administrators of one site; existing entries keep working.
- Next — One real MX: the address it answers SNMP on, and whether a read-only key sees the SNMP password.

## 2026-12-29 · Claude · FortiGate set up by Stratum

- Branch `claude/fortigate-self-setup` · base `4a61cef` (main) · tip is the commit adding this entry.
- Feature — Add device can set up a FortiGate for you. Paste one block of commands on the FortiGate and its API key in Stratum. Stratum shows what it will change, then turns on SNMP, sends the firewall's logs to the Stratum Relay and allows blocking clients at that firewall. If a step fails, it takes its changes back.
- Feature — Adding a FortiGate by hand now asks for its API key as well, next to SNMP and the syslog commands.
- How — `fortigate_setup.py` reads the FortiGate, shows each change, and writes only what was reviewed (digest). Each write is read back; a failure, or no SNMP answer, takes them back in reverse. It rides on `connection_checks.py` with a `task`, so it runs on the server over the relay of the site. SNMP passwords are made on the server and never reach the browser. Quarantine is switched on through `firewall_access.change`. Refused while Port changes is off or the organization requires approvals.
- API and data — `GET /fortigate-setup?site=`, `POST /fortigate-setup/check`, `POST /fortigate-setup`, `GET /fortigate_setup.js`. `remote_results.Check` has `setup`. A check job for a relay has `task`. Migrations: none.
- Checks — All 196 test files on SQLite, each file on its own. `test_fortigate_setup.py` with a FortiGate simulated from public documentation, one test through a real Stratum Relay with TLS and SNMP. `tests/fortigate_setup_app.py` in Chromium, wide and at 390 px. Not run: PostgreSQL, the Docker images.
- Watch — Not tried on a real FortiGate. That syslog settings need Log & Report Read/Write is inferred from Fortinet's permission names. With VDOMs, syslog is a global setting sent from the management VDOM, and an address in another VDOM may be refused as its source; the setup is then taken back.
- Next — One run on a spare FortiGate, with and without VDOMs. `claude/meraki-firewall-sites` also edits the guided handoff in `enroll.js`: keep both branches of it.

## 2026-12-29 · Claude · A quieter sign-in page

- Branch `claude/tactile-feedback` · base `2772966` (this branch) · tip is the commit adding this entry. Asked for by Sam on 2026-12-29.
- Feature — The sign-in page shows only the animation and the form: the text, the pause button and the note about encryption are gone.
- How — `index.html`, `scenes.js`. The background still stands still with reduced motion, and `Artwork only` under Appearance has no motion.
- API and data: none. Migrations: none. No signed file changed.
- Checks — See the entry below, and the whole Python suite on SQLite.

## 2026-12-29 · Claude · Buttons, switches and cards that answer the hand

- Branch `claude/tactile-feedback` · base `bfc4042` (main) · tip is the commit adding this entry. Asked for by Sam on 2026-12-29.
- Feature — Checkboxes draw their check, and settings that turn something on or off are switches with a spring now. Buttons give way more clearly when pressed, also in the phone app.
- Feature — With a mouse, a soft light follows the pointer along the borders of cards.
- Fix — A switch that saves at once goes back when the server refuses the change.
- How — `motion.css`, `mobile.css`, and `press` and the light after it in `app.js`. Rules: `docs/animated-visuals.md`.
- API and data: none. Migrations: none. No signed file changed.
- Checks — `test_app`, `test_product_name`, `test_deploy`; `tests/motion.cjs` (now also a switch that fails and the light), `tests/menu.cjs`, `tests/switch_face.cjs`. Frames with the mouse moving over cards, headless Chrome without a graphics card: 60 per second, 58 to 61 with the processor slowed four times. Not run: the whole Python suite, Firefox, Safari.
- Watch — A new on/off setting becomes a switch when its checkbox has the name `enabled`.

## 2026-12-29 · Claude · Sign the installers 2026.12.29.2

- Branch `claude/signed-1229` · base `d982349` · tip is the commit adding this entry. Sam signed on 2026-12-29.
- How — Both MSIs built on Sam's computer from `d982349` in the clean build environment, and the publisher's signature in `outer-windows.json`, `outer-docker.json` and `outer-native.json`. The Docker and Linux archives are those of `d982349`.
- API and data: none. Migrations: none.
- Checks — `outer_build.py check`: signed and current. The modules in both MSIs match the commit, upgrade code and product names are unchanged, `verify_tray.py` and the secret scan on both. `test_outer_build.py` on Windows.
- Watch — Not tested: these MSIs on a computer, or an automatic update to them.
- Next — Release notes are generated in the merge to main.

## 2026-12-29 · Claude · Install files 2026.12.29.2, built and waiting for the signature

- Branch `claude/signed-1229` · base `a2f0cd0` (main, 2026.12.29.1) · tip is the commit adding this entry.
- How — `WINDOWS` and `DOCKER` in `outer_version.py` and `VERSION` in `outer_linux.py` are 2026.12.29.2. `stratum-outer-docker.tar.gz` and `stratum-outer-linux.tar.gz` are built from this tree (`outer_build.py build docker`, `build native`). Not done, because only Sam can: the two MSIs (`python windows/build.py` on Windows) and the signatures (`python outer_build.py sign windows docker native`).
- API and data — none. Migrations: none.
- Checks — `outer_build.py check` names only the missing signatures and the Windows build. Before the build, on `claude/connector-installers` (the same box files except for the product names): a virtual mini PC without a security chip and a virtual machine without a virtual TPM installed from their images, restarted, built the sensor, showed their claim codes and joined a site; the box showed its serial number; the repair menu's connection test passed; a claim code survived a power cut; after the test server was upgraded to main both took 2026.12.29.1 by themselves within three minutes. On the box: no account, `kernel.sysrq=0`, `lockdown=integrity`, cloud-init off, firewall on. An install with a TPM restarted into its encrypted disk by itself.
- Watch — Not tested on an install: DNS blocking with `STRATUM_DNS=1`, the decoys of the Deception plugin, and the texts with the new names. The first start needs Docker Hub and pypi.org; the installer checks both before it erases the disk. A virtual machine was the only hardware: no real mini PC, no Hyper-V or VMware host yet.
- Next — Sam builds the MSIs and signs. Then one start of each image from main.

## 2026-12-29 · Claude · Combined release: Stratum Relay, two plugins and the product names

- Branch `claude/release-1228` · base `f503284` (main) with `claude/relay-pages`, `claude/connector-combined`, `claude/stratum-intake` (holds `claude/connector-plugins`), `claude/fortigate-quarantine`, `claude/security-alert-marks`, `claude/noc-overhaul`, `claude/animated-visuals` and `claude/product-names` · tip is the commit adding this entry. Merged on Sam's words of 2026-12-28. The entries below describe each part.
- Feature — The parts of Stratum have their own names now. The program at a site is a Stratum Relay (before: Stratum Sensor, connector or box), and in a virtual machine a Stratum VRelay. The server is Stratum Core. Monitoring is Stratum Pulse, Automations is Stratum Flow, discovered devices are under Stratum Discover, Local AI is Stratum Intelligence, HA setup is Stratum Continuity, and ChangeGuard is Stratum ChangeGuard. Searching for the old page names still finds them.
- Feature — Relays is a section of the main menu, with All relays, Stock, Updates and Plugins. The list finds a Stratum Relay by name, site, version or serial number, and what needs attention at any site stands above it.
- Feature — Every Stratum Relay has its own page with Status, Activity, Devices and Features. It shows what happened in the last 30 days, how much of the last week it was connected, and every device that sends logs or traps to it.
- Feature — The Features tab switches DNS blocking, threat lists for the firewall, intrusion detection and plugins on and off for the site.
- Feature — Plugins add a feature to the Stratum Relays of every site or of some. Removing one keeps its settings and history.
- Feature — Decoys are now the plugin Stratum Deception. It describes each visit: when, how long, what the visitor tried, with which program and which accounts, and whether it showed up at your other sites. Passwords are still never kept. Sites that had decoys on keep them.
- Feature — Reading a copy of a site's traffic is now the plugin Stratum Intake, with the port mirror setup, Decrypted traffic and Call quality. Sites that use a copy keep it.
- Feature — There are two installers for a site now: Stratum Relay for a mini PC, and Stratum VRelay for a virtual machine on Hyper-V, VMware or another host. A mini PC without a security chip (TPM) can be installed too. Its disk is then not encrypted, and Stratum shows that.
- Feature — A Stratum Relay on a mini PC can be repaired on site with a screen and a keyboard: set the network address, test the connection and restart. Network settings that do not reach Stratum are taken back by themselves.
- Feature — Ubuntu on a Stratum Relay is hardened further, and Docker there gets its security updates by itself.
- Feature — Updates can go to a test group of sites first. The other sites follow after a time you choose, if the test group ran the version without a problem.
- Feature — A Stratum Relay can answer DNS for its site and leave out the names on the threat lists. It is off until you turn it on under Security › DNS lookups, which shows what was blocked and for which device.
- Feature — A Stratum Relay can offer the threat lists to the site's firewall, which blocks what is on them. It works with FortiGate and Palo Alto. Turn it on under Security › Threat intelligence.
- Feature — A client can be quarantined at the FortiGate, on any make of switch or access point. It is off until you allow it for that firewall under Configure › Access. Stratum Flow can do it too, with a new trigger, action and template.
- Feature — The red number on Security leads to its cause: each page in the menu has its own number and starts with a list of its alerts. Alerts can be dismissed and brought back.
- Feature — The NOC dashboard starts with what needs attention, worst first, and shows every device and the internet link of the site. The wall display fits one screen without scrolling.
- Feature — The main menu has no submenus any more. Opening a section shows all its pages.
- Feature — The sign-in page has a cleaner layout and a calm moving background. Other scenes, or a still picture, are under Appearance.
- Feature — The network diagram has a 3D view that you can turn with the mouse. History › Interfaces has a Replay of the busiest ports over time.
- Feature — Buttons show when they are working, and show a check when your change is saved.
- Fix — Exposure scan, Firewall logs, Decrypted traffic and Intrusion detection had no mark in the menu, and a client held in quarantine counted as a red alert.
- Fix — The mini PC installer checks the network and your Stratum server before it erases the disk, and names what is missing. Before, it stopped with "An error occurred".
- Fix — The SysRq keys still worked on the keyboard of a mini PC. They are off now.
- Fix — An automation run that worked on Retry failed steps is shown as succeeded, and on a phone the summary of a new automation no longer covers the form.
- Fix — A site with only a wireless controller gets a NOC dashboard, and the dashboard says when issues could not be read.
- Fix — The network diagram stays smooth on very large sites.
- Migrations: 162 to 165 and 168 to 172. 166 and 167 are on main already.
- Checks — Whole suite on SQLite: 4,003 passed, 43 skipped, 3 failed. PostgreSQL, before the last changes to the sign-in page and Stratum Intake: 4,014 passed, 32 skipped, the same 3 failed. The three are the signature checks of `test_outer_build.py`. On Docker with PostgreSQL 17: upgrades from `1c740cb` and `f503284` with every account and stored secret kept, and all 84 pages of the built image. A relay with the code of `74bcba3` took the new release and reconnected.
- Watch — The signed installs are still 2026.12.26.20. Sites keep them and are offered nothing else, because `outer_release.shipped` offers only what is signed. DNS blocking and the visit details of Stratum Deception need the next signed install at an existing site. Windows, Docker and Linux all have to be built and signed.
- Watch — Not run: a real FortiGate, a real port mirror, a rebuilt Windows installer. The two test installs of the new images had not joined a site yet.
- Next — `claude/connector-combined` finishes the test installs and builds the three installs, then Sam signs.

## 2026-12-28 · Claude · A calmer sign-in page, and buttons that show their work

- Branch `claude/animated-visuals` · base `2145f22` (`claude/release-1228`) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28.
- Feature — The sign-in page has a cleaner layout and a calm background. The other scenes are still there under Appearance.
- Feature — Buttons respond when you point at them and press them. They show when they are working, and show a check when your change is saved.
- How — `layers` in `scenes.js` is the first choice; a scene chosen before stays. `api()` in `app.js` passes each request to `press`, which finds the button whose click started it. Rules: `docs/animated-visuals.md`.
- API and data: none. Migrations: none. No signed file changed.
- Checks — `test_app`, `test_product_name`, `test_deploy`: 80 passed, 2 skipped. `tests/motion.cjs` (now also buttons: saved, redrawn, failed, queued, deleting) and `tests/menu.cjs`. `tests/browser.cjs` stops at line 335, with and without this change. `rename_connectors.py` changes nothing. Not run: the whole Python suite, Firefox, Safari.
- Watch — The phone app (`mobile.js`) has its own buttons and is unchanged. A dialog that closes after saving shows no check.

## 2026-12-28 · Claude · Stratum Intake on the Features tab, for the release

- Branch `claude/intake-for-release` · base `claude/release-1228` (ec131ed, then 2145f22) · tip is the commit adding this entry. Merges the last two commits of `claude/stratum-intake` (3c46e7f).
- How — `plugin_state` of `intake.py` answers for every site; before, the Plugins page showed Waiting for each connector. The Features tab shows Stratum Intake and Stratum Deception through `pluginsView.feature` alone, so `pluginsView.add(key)` and the button Add Stratum Intake at Intrusion detection are gone.
- Migrations: none. No signed file changed.

## 2026-12-28 · Claude · Sam's product names

- Branch `claude/product-names` · base `claude/release-1228` (`ec131ed`) · tip is the commit adding this entry.
- Feature — The parts of Stratum have their own names now. The program at a site is a Stratum Relay (before: Stratum Sensor, connector or box), and in a virtual machine a Stratum VRelay. The server is Stratum Core. Monitoring is Stratum Pulse, Automations is Stratum Flow, discovered devices are under Stratum Discover, Local AI is Stratum Intelligence, HA setup is Stratum Continuity, and ChangeGuard is Stratum ChangeGuard. Nothing moved, and searching for the old page names still finds them.
- Names live in `rename_connectors.py`: `NAME`, `VIRTUAL`, `PRODUCTS`, `PAGES`. Run `python rename_connectors.py` after every merge; a second run changes nothing. File, service, route, event, table and setting names did not change, nor did the names inside the MSI that Windows upgrades by.
- `box_screen.py` reads the reason of a failed setup from what `box-setup.sh` prints: it accepts "Stratum Relay:" and the former "Stratum box:". The installer images download as `stratum-relay-ubuntu-*.iso` and `stratum-vrelay-ubuntu-*.iso`.
- Migrations: none.
- Watch — Signed files of the Docker, Linux and Windows installs changed (texts only): build all three again before Sam signs. Until then three cases of `test_outer_build.py` fail.
- Watch — Flow analysis (NetFlow) is not Stratum Flow (automations).

## 2026-12-28 · Claude · Large diagrams hold their frame rate

- Branch `claude/animated-visuals` · base `24f535a` (this branch, with `claude/release-1228` at ec131ed) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28: 30 to 60 frames per second.
- How — The 3D diagram (`EASE`, `pace()` in `diagram3d.js`) and the flat one (`TOPO_MOVING`, `topoWatch()` in `diagram.js`) measure their frames and draw less when these are slow. If the simplest 3D view stays under 30, the flat diagram comes back with a message.
- API and data: none. Migrations: none. No signed file changed.
- Checks — 123 devices and 230 links at 1920×1080 in headless Chrome without a graphics card, once settled: flat 60 frames per second and 3D 60; with the processor slowed four times, flat 57 to 61 and 3D 45 to 61. `tests/motion.cjs` covers both limits. Not run: a real graphics card, Firefox, Safari.
- Watch — On such a site a slow computer shows fewer names in 3D and fewer moving links. The first second after opening 3D is slower.

## 2026-12-28 · Claude · Security alerts lead to their finding, and can be dismissed

- Branch `claude/security-alert-marks` · base `1c740cb` (main, 2026.12.27.2) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28.
- Feature — The red number on Security now leads to its cause. Each entry in the Security menu has its own number, they add up, and the page starts with a list of its alerts. Show takes you to the finding.
- Feature — Security alerts can be dismissed, one by one, per page or all at once, and brought back. The finding stays on its page. An alert returns when it gets worse, and otherwise after 7 or 30 days.
- Fix — Exposure scan, Firewall logs, Decrypted traffic and Intrusion detection had no mark in the menu, and those of Threat intelligence, DNS lookups and Decoys waited until their page was opened. A client held in quarantine counted as a red alert.
- API and data: `GET /security-alerts/dismissed`, `POST /security-alerts/dismiss` and `/restore` (`security_alerts.py`). The summaries of threat intelligence, DNS lookups, the exposure scan and decoys name their `alerts`. `securityOverview.alerts()` is the one source of open Security alerts in the browser.
- Migrations: 162. No signed file changed.
- Checks — See FEATURE_STATUS.md. New: `test_security_alerts.py`, and `tests/security_alerts_app.py` in Chromium.
- Next — Look at it with real findings.
- Watch — Pages of the Security section no longer set their own menu count. `claude/noc-overhaul` reads `securityOverview.alerts()`.

## 2026-12-28 · Claude · Block a client at the firewall from an automation

- Branch `claude/fortigate-quarantine` · base `f798ebe` (this branch, on main `74bcba3`) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28.
- Feature — Automations can block a client at the FortiGate. The new trigger Client recommended for quarantine names the client, the action Block the client at the firewall bans it for the hours you choose, and a template has both. Nothing is enabled until you do it.
- Fix — An automation run that worked on Retry failed steps is shown as succeeded. It was shown as failed.
- Fix — On a phone, the summary of a new automation no longer covers the form.
- How — `automations._client_subjects` reads `quarantine_advice`; `step_quarantine` holds the client through `quarantine.begin`, as actor `automation:<id>`, and waits for the firewall. `auto_quarantine.for_automation` has the checks of acting without a person (shared as `_protected` and `_let_go`), without those for the port. A check that cannot be made is a no.
- API and data — The automation catalog has `client.threat`, `quarantine.firewall`, the template `client-firewall-block`, and `triggers` and `hint` for each action. Migrations: none.
- Checks — Whole suite on SQLite: 3,832 passed, 42 skipped. On PostgreSQL the automation, quarantine and firewall tests: 122 passed. Template, builder, a blocked client and its run clicked through in Chromium at 1376 pixels, the builder at 390, with a simulated switch and FortiGate (`tests/firewall_quarantine_app.py`). Not run: Docker, a site with a connector end to end.
- Watch — Not tried on a real FortiGate. Detection rules only notify, because Stratum never counts them as clear. An organization that requires a second administrator gets the notification, not the block.
- Next — Sam merges, and tries it with a spare client.

## 2026-12-28 · Claude · Quarantine a client at the FortiGate

- Branch `claude/fortigate-quarantine` · base `74bcba3` (main) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28.
- Feature — A client can be quarantined at the FortiGate. The firewall blocks everything it sends through it, on any make of switch or access point, until you release it or the timer ends. It is off until you allow it for that firewall under Configure › Access.
- Feature — A client held in quarantine can be held in a second way too, for example at the firewall and at its port.
- How — `firewall_ban.py` adds the client's IPv4 addresses to the FortiGate's banned list (`monitor/user/banned/add_users`), reads it back, and lifts only its own (`clear_users`). `quarantine.py` checks each ban every 10 minutes: it follows a new address, lifts one that another device has, and sets the ban again after a restart of the firewall. Runs on the server, over the relay for a site with a connector.
- API and data — `POST /clients/quarantine` takes method `firewall` with the firewall as `device`; `/clients/quarantine/about` has `firewalls` and `addresses`; `/devices/{id}/firewall-access` has `quarantine`. The device write setting `quarantine` is now called Block clients on controllers and firewalls.
- Migrations: 164 (`quarantines` rebuilt with method `firewall`, `hold_job` and `checked`; `firewall_access.quarantine`). 163 is `claude/firewall-threat-feeds`.
- Checks — Whole suite on SQLite: 3,816 passed, 42 skipped, 1 failed; that one expected every way to hold a virtual machine to be refused, the test is corrected and passes. After the last text changes the quarantine, port, deploy and naming tests ran again and passed. On PostgreSQL the quarantine, firewall, FortiGate, port, approval, timeline, undo and phone tests: 293 passed. Dialog, page, release and Access clicked through in Chromium with a simulated FortiGate, at 1376 pixels, and the dialog at 390 (`tests/firewall_quarantine_app.py`). Not run: Docker, a site with a connector end to end, the whole suite on PostgreSQL.
- Watch — **Not tried on a real FortiGate.** The calls and the profile permission (User & Authentication Read/Write, Network Read) come from public sources, and Fortinet does not document the fields of the reply, so any field that equals the address counts. Only traffic through the firewall is blocked, and only IPv4.
- Next — Sam tries it on a spare client, and decides whether automatic quarantine may use the firewall. Until then it never does.

## 2026-12-28 · Claude · Stratum Intake: the port mirror as a plugin

- Branch `claude/stratum-intake` · base `claude/connector-plugins` (2aee13b, merged again at 6b9414c, then `claude/relay-pages`) · tip is the commit adding this entry. Sam asked on 2026-12-28 for the port mirror to be a plugin, and chose the same day that Call quality and Decrypted traffic move with it. For a release after the connector one.
- Feature — Reading a copy of a site's traffic is the plugin Stratum Intake now, under Relays, Plugins. It holds the port mirror setup, the copy of the traffic in Intrusion detection, Decrypted traffic and Call quality. Sites that use a copy keep it with this update. Intrusion detection on firewall logs works without it.
- How — `intake.py` answers whether a site has the plugin and holds `plugin_changed` and `plugin_state`. `decrypted.attach`, `config`, `accept_from_site` and `readers` ask it, so the connector is told nothing and what it still sends is dropped. Settings and history stay. `intrusion._copy` and `_broken` leave the engine out where it is off. A new port mirror through `switch_config.py` is refused without it, removing one is not.
- API and data — `GET /intrusion` has `intake` per site. `GET /decrypted` and `/calls` list only sites with the plugin. `/decrypted/summary`, `/port-mirrors` and turning on either page answer 404 without it.
- Migrations: 170 (rows in `plugin_sites` where a copy is in use). Needs 169 of `claude/connector-plugins`. No signed file changed.
- Checks — Whole suite on SQLite after both merges: 3,958 passed, 43 skipped, 2 failed: `test_the_shipped_install_is_signed_and_current` for docker and native waits for the signature of the connector release and is not from here. On PostgreSQL `test_intake.py`, `test_decrypted.py`, `test_port_mirror.py` and `test_plugins.py` pass. `tests/intake_app.py` clicks through adding, using and removing it in Chromium.
- Watch — No real mirror has been tried. A mirror that was set up on a switch but never brought a packet does not count as in use, so such a site starts without the plugin.
- Merged — `claude/relay-pages` (8659e3c). Plugins is the fourth page of the Relays section. The Features tab shows Stratum Intake and Stratum Deception through `pluginsView.feature` (`plugins.js`): Add where the site is without the plugin, its own actions and Remove where it has it. `plugin_state` of `intake.py` answers for every site ("") too; before, the Plugins page showed Waiting for each connector.
- Next — Merge after `claude/connector-plugins` and `claude/relay-pages`. The branch contains both.

## 2026-12-28 · Claude · Plugins for Stratum Sensors, and Stratum Deception

- Branch `claude/connector-plugins` · base `claude/connector-combined` (24b34c4) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28: more visibility into the decoys, as a plugin that a client installs on its Stratum Sensors. For the release after the combined one.
- Feature — Relays has a Plugins page. Add a feature to the Stratum Sensors of every site or of some, see how it does at each one, and remove it. Removing keeps its settings and history.
- Feature — Decoys are now the plugin Stratum Deception. Sites that had decoys on keep them.
- Feature — Stratum Deception describes each visit: when, how long, what the visitor did, with which program, and which Windows account and computer name it used. It says in plain words what a visitor looks like, recognizes it at your other sites, and shows visits per day and every account somebody tried. Passwords are still never kept.
- How — `plugins.py`: one list, `PLUGINS`; a site's row wins over the organization's. The hub enforces it (`decoys.config` answers None without the plugin). No new file in the connector release. `decoy.py`: the player classifies a visit into fixed words (`DID`, `TOOLS`), the door times it and passes at most 20 per device and exchange. Control format stays 1.
- API and data — `GET` and `POST /plugins`, `GET /decoys/visitor?site=&source=`. `/inventory` gains `plugins` and `plugin_pages`. `GET /decoys` gains `timeline`, `accounts`, and per visitor `signs`, `computer` and `elsewhere`. Routes that change decoys answer 404 where the plugin is off.
- Migrations: 169 (`plugins`, `plugin_sites`, installs Deception where a site has decoy settings) and 171 (`decoy_visits`).
- Signed files changed: `decoy.py` (Docker and Linux). `test_the_shipped_install_is_signed_and_current[docker]` and `[native]` fail until Sam signs; they fail on the base too, for other files.
- Checks — The whole suite on SQLite: 3,906 passed, 42 skipped, 2 failed (the two signature checks above), and `test_tunnel.py` could not remove its temporary folder once (passed when run again). `test_plugins.py`, `test_decoys.py`, `test_incidents.py`, `test_history.py` and `test_database_failover.py` on PostgreSQL 16 (a local server behind a stand-in for `pgserver`): 61 passed, 4 skipped. `tests/deception_app.py` and `tests/menu.cjs` in Chromium; ruff. Nmap, smbclient, impacket, curl and Telnet against the running decoys in network namespaces, and an old installation with a new Stratum Sensor and the reverse. Not run: image build, helm lint, a real site.
- Watch — An installation from before this keeps its decoys and only counts; visits are described after the next signed install. `claude/security-alert-marks` also edits `decoys.py` and `decoys.js`.
- Next — Sam reviews. Merge after the combined release, sign, then try it at a real site with Windows' own file browser.

## 2026-12-28 · Claude · Relays in the main menu, and one page per connector with tabs

- Branch `claude/relay-pages` · base `claude/connector-visibility` with `claude/flat-menu` merged · tip is the commit adding this entry. Asked for by Sam on 2026-12-28.
- Feature — Relays is a section of the main menu, with All relays, Stock and Updates. What needs attention at any site stands above the list.
- Feature — The page of a Stratum Sensor has four tabs: Status, Activity, Devices and Features.
- Feature — The Features tab switches DNS blocking, threat lists for the firewall, decoys and intrusion detection on and off for its site.
- Feature — The main menu has no submenus any more. Opening a section shows all its pages.
- Feature — The "Read-only polling" label in the menu is gone, because Stratum also makes changes.
- How — `connectors`, `connector-stock` and `connector-updates` are organization pages now, so the choice between this site and all sites is gone. Add Stratum Sensor asks for the site. The open tab is the `tab` key of the address. A feature adds itself with `connectorFeatures.add` in its own file and uses the dialogs it already has, which stay on the Security pages too. The Plugins page of `claude/connector-plugins` gets the fourth place in the menu, marked in `index.html`.
- API and data: none. Migrations: none.
- Checks — `tests/fleet.cjs`, `tests/sensor_page.cjs`, `tests/connector_stock.cjs`, `tests/sensor_update.cjs`, `tests/menu.cjs`, `tests/tenancy.cjs` and `tests/dhcp_agents.cjs` in Chromium, the first two also at phone width. pytest for the console, deployment, naming, release notes, connector, decoy, DNS, feed and intrusion modules: 249 passed. The whole suite ran on the branch below; since then only pages, one route for a script and the migration's number changed.
- Watch — `tests/browser.cjs` stops at line 333 (`#console-key`) on `claude/connector-fleet` too, before it reaches these pages.
- Next — `claude/product-names` runs its rename over this, then merge when Sam agrees.

## 2026-12-28 · Claude · What each Stratum Sensor on site is doing, and what happened to it

- Branch `claude/connector-visibility` · base `claude/connector-fleet` (the connector work in one branch) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28.
- Feature — The page of a Stratum Sensor shows what happened to it in the last 30 days: outages, restarts, updates, problems that began or ended, tamper alerts and what an administrator changed.
- Feature — It shows how much of the last week the Stratum Sensor was connected, and every time it was away.
- Feature — It lists every device that sends logs or traps to it, when each was last heard, and why messages are refused. Devices with a problem come first. Charts show how much arrives, and devices at the site that do not answer are named.
- Feature — The list of all Stratum Sensors shows what happened lately at every site, and what each Stratum Sensor received in the last hour.
- Fix — The page of a Stratum Sensor fits on a phone: the status of each job was cut off.
- How — `connector_log.py` writes one line when a connector comes back, restarts, updates, changes address, takes over from another or has a problem. Tamper alerts, kept logs and administrator actions are read from where they are kept already. A gap up to 60 seconds is a reconnect; three in an hour get one line. An outage while the server itself restarted is not counted against the connector. Lines are kept 90 days, at most 300 a day per connector, and hold nothing a device sent.
- API and data — `GET /connectors/{id}/health` adds `heard`, `traffic`, `reachable` and `log`. `GET /connectors/overview` adds `lately`, and `hour` per connector.
- Migrations: 172 (table `connector_log`; 169 to 171 belong to `claude/connector-plugins` and `claude/stratum-intake`).
- Checks — Whole suite on SQLite: 3,932 passed, 43 skipped, 3 failed. Two are the signature tests of `test_outer_build.py`, which wait for Sam's signature. The third, `test_approvals.py::test_bulk_change_is_one_request_sent_in_order`, compares an order and passed when its file ran again. `test_connector_log.py` and `test_connector_stock.py` also on PostgreSQL 16. `tests/sensor_page.cjs`, `tests/fleet.cjs`, `tests/connector_stock.cjs`, `tests/sensor_update.cjs` and `tests/menu.cjs` in Chromium. ruff clean.
- Watch — The history starts with this update. Not run: a real Stratum Sensor on site.
- Next — Merge after `claude/connector-fleet`, when Sam agrees.

## 2026-12-28 · Claude · The connector work in one branch

- Branch `claude/connector-fleet` · base `7182a84` with `claude/connector-combined` merged in · tip is the commit adding this entry. The entries below describe each part.
- Feature — The on-site box has two installers now: Stratum Connector for a mini PC, and Stratum VConnector for a virtual machine on Hyper-V, VMware or another host. Both are under Stratum Sensors, Set up a Stratum Connector or VConnector.
- Feature — A mini PC without a security chip (TPM) can be installed from its own entry in the start menu. Its disk is not encrypted, and Stratum shows that and says what to do when the box goes missing. With a chip nothing changes: the disk is always encrypted.
- Feature — Ubuntu on the box is hardened further: programs it does not need are off, the kernel is locked down, Ubuntu's first-start setup cannot bring an account later, and Docker gets its security updates by itself too.
- Fix — The box's kernel settings lost against Ubuntu's own file, so the SysRq keys still worked on its keyboard. They are off now.
- Feature — Shipping and swapping also work for mini PCs without a security chip and for virtual machines. Their key can be copied with the disk, so Stratum warns when a second computer asks to join with the same key.
- Feature — Prepare a connector box in your office and ship it ready to plug in: take it in once with its claim code, then assign its serial number to a client's site. The box joins by itself, with no code to type there.
- Feature — Swap a failed connector: the replacement takes over its site, name and settings, and the old one is blocked with its serial number.
- Feature — Every Stratum Sensor has a serial number now, like ST-7K3F-9Q2M. Stratum gives it when the sensor is added, shows it in the Stratum Sensors dialog, and never uses it twice. Sensors you already have get theirs at the update.
- Feature — A Stratum Sensor on a mini PC can be repaired on site. With a screen and a keyboard, press Enter for a small menu: set the network address, test the connection to Stratum and restart. A failed test shows an error code to read out on the phone; the guide explains each one.
- Feature — New network settings that do not reach Stratum are taken back by themselves unless someone at the box keeps them. Stratum raises an alert when the network settings of a box were changed at its screen.
- Fix — The mini PC installer checks first that it has a network, reaches Ubuntu's package server and reaches your Stratum server. If one is missing, it names it on the screen and changes nothing. Before, it stopped with "An error occurred".
- Feature — The guide for the mini PC has a table "If it stops": each message on the screen, and what to do.
- Feature — A Stratum Sensor can answer DNS for its site and leave out the names on the threat lists, so a device that asks for a bad name gets no address. It works with any firewall. Turn it on under Security › DNS lookups. It is off until you do, and your clients use it only once your DNS or DHCP server sends them there: the page shows the steps for both.
- Feature — Security › DNS lookups shows which names were blocked and for which device, with Quarantine and Allow beside them, and an alert warns when a site's Stratum Sensor stops answering DNS.
- Feature — A Stratum Sensor can offer the threat lists on the site's own network, and your firewall reads them from there and blocks what is on them. FortiGate calls this an external threat feed, Palo Alto an external dynamic list. Turn it on under Security › Threat intelligence, which also shows what to enter on the firewall and which firewall reads the lists.
- Feature — The lists for a firewall leave out your allowlist, big providers, well-known sites and your sites' own internet addresses, and hold the strongest entries first when a firewall takes no more. When Stratum or the internet is away, the Stratum Sensor serves its last complete copy.
- Feature — Overview › Stratum Sensors › All sites lists every Stratum Sensor of the organization with its site, health and version, and finds one by name, site, version or serial number.
- Feature — Updates can go to a test group of sites first. The other sites follow by themselves after a time you choose, if the test group ran the version without a problem. You can hold a version back or release it to all sites at once.
- API and data — `GET /connectors/overview` tells `machine` (physical or virtual) per connector, from the box's own report.
- Migrations: 163, 165, 166, 167 and 168.
- Checks — Whole suite on SQLite: 3,926 passed, 43 skipped, 2 failed. The two are `test_outer_build.py::test_the_shipped_install_is_signed_and_current` for docker and native: signed files changed and wait for Sam's signature. On PostgreSQL 16: `test_connector_rollout.py`, `test_connector_updates.py`, `test_connector_serial.py`, `test_connector_stock.py`, `test_dns_block.py` and `test_dns_blocking.py`, 85 passed. `tests/fleet.cjs`, `tests/connector_stock.cjs`, `tests/sensor_update.cjs` and `tests/menu.cjs` in Chromium. ruff clean.
- Watch — Signed files changed (`outer_build.py check` names them): the tests that need a current signature fail until Sam signs.
- Next — Sam signs, then merges when he agrees.

## 2026-12-28 · Claude · Two installers, a box without a security chip, and a harder Ubuntu

- Branch `claude/connector-installers` · base `claude/sensor-iso-tests` (30a747c) with `claude/connector-serials` and `claude/box-repair-screen` merged in · tip is the commit adding this entry. Asked for by Sam on 2026-12-28: two installers (Stratum VConnector, the virtual appliance, and Stratum Connector, the physical one), hardening, and mini PCs without a security chip.
- Feature — The on-site box has two installers now: Stratum Connector for a mini PC, and Stratum VConnector for a virtual machine on Hyper-V, VMware or another host. Both are under Stratum Sensors, Set up a Stratum Connector or VConnector.
- Feature — A mini PC without a security chip (TPM) can be installed from its own entry in the start menu. Its disk is not encrypted, and Stratum shows that and says what to do when the box goes missing. With a chip nothing changes: the disk is always encrypted.
- Feature — Ubuntu on the box is hardened further: programs it does not need are off, the kernel is locked down, Ubuntu's first-start setup cannot bring an account later, and Docker gets its security updates by itself too.
- Fix — The box's kernel settings lost against Ubuntu's own file, so the SysRq keys still worked on its keyboard. They are off now.
- How — `box-setup.sh`: `chosen` reads `stratum.virtual` or `stratum.nochip` from the kernel's command line, which the start menus (`box-grub.cfg`, `box-grub-virtual.cfg`) set. `check` takes the disk's passphrase out of the answers when there is no chip, `install` then skips clevis and writes `$STATE/open-disk` next to `managed-disk`. `harden` has the new settings, in `/etc/sysctl.d/99-stratum-box.conf`. `first` writes `/etc/cloud/cloud-init.disabled` on a managed box. `box_image.KINDS` names the two images; `answers("virtual")` adds `open-vm-tools` and `qemu-guest-agent`. `box_guard.machine` reports physical or virtual. The serial number reaches the box in the answer to its guard report (`box_security.accept_from_site`), and `site_box.Box.note_serial` writes it to the sensor's state as `serial`.
- API and data — `GET /connectors/box-image` and `/check` take `kind=physical|virtual`. New fact `machine` in a box's report. `rename_connectors.py` keeps "Stratum Connector" with a capital C.
- Migrations: none here (166 comes with `claude/connector-serials`).
- Signed files changed: `box-setup.sh`, `box_guard.py`, and `box_screen.py` (new, from the repair screen). `python outer_build.py check` names them, and `test_the_shipped_install_is_signed_and_current[docker]` fails until Sam raises `outer_version.py`, builds and signs the docker install. Windows and native are untouched.
- Checks — `test_box.py`, `test_box_image.py`, `test_box_screen.py`, `test_app.py`, `test_connector_serial.py`, `test_product_name.py` pass; ruff and shellcheck are clean. Both images were downloaded through their buttons from a server built from this branch. Installs in virtual machines were still running when this was written; see the thread for their result.
- Watch — Whether a box without a chip may be installed at all is Sam's decision (asked on 2026-12-28, not answered when this was written). Whether "Stratum Connector" replaces "Stratum Sensor" everywhere is open too: only the installers use the new names.
- Next — Sam signs. Then merge with `claude/dns-blocking` work of the DNS thread if it also changes signed files, so that he signs once.

## 2026-12-28 · Claude · Ship and swap connectors by serial number

- Branch: `claude/connector-ship-swap`, on top of `claude/connector-serials` (b565adc).
- Feature — Shipping and swapping also work for mini PCs without a security chip and for virtual machines. Their key can be copied with the disk, so Stratum warns when a second computer asks to join with the same key.
- API and data — New: `GET /connectors/stock`, `POST /connectors/stock`, `POST /connectors/stock/remove`, `POST /connectors/{id}/swap`. `POST /connectors` also takes `serial` (a box in stock). `GET /connectors` rows have `replaces` and `copied`. The hub tells a waiting box in stock its `serial`.
- Migrations: 167 (`connector_units`, `site_connectors.replaces`, `site_connectors.copied`).
- Checks — `test_connector_stock.py` on SQLite and PostgreSQL, `test_box.py`, `test_connectors.py` and `test_connector_rotation.py`; `tests/connector_stock.cjs` in Chromium at 1376 and 390 pixels; ruff, `outer_build.py check`. Whole suite on SQLite: 3,813 passed, 42 skipped; one teardown error (a temporary folder was not empty, `test_suspicious.py`), which passes when run again. Not run: a real mini PC, Docker.
- Feature — Prepare a connector box in your office and ship it ready to plug in: take it in once with its claim code, then assign its serial number to a client's site. The box joins by itself, with no code to type there.
- Feature — Swap a failed connector: the replacement takes over its site, name and settings, and the old one is blocked with its serial number.
- Watch — A serial number is a label and must never let anything in; the claim code (the fingerprint of the box's key) does. `connector_stock.take_over` lists what a replacement inherits: a new per-connector setting has to be added there. No signed file changed. Without a TPM the box's key is a file that can be copied: `connector_stock.copied` records a second computer with the same first key and the console warns; nothing is revoked by itself. Agreed with `claude/connector-installers`, which makes that install.
- Next — Merge after `claude/connector-serials`. Try one swap with two real mini PCs.

## 2026-12-28 · Claude · A serial number for every Stratum Sensor

- Branch `claude/connector-serials` · base `74bcba3` (main) · tip is the commit adding this entry. Sam asked on 2026-12-28 that each one has a serial number.
- Feature — Every Stratum Sensor has a serial number now, like ST-7K3F-9Q2M. Stratum gives it when the sensor is added, shows it in the Stratum Sensors dialog, and never uses it twice. Sensors you already have get theirs at the update.
- How — `connector_serial.py`: `make` (from the entry's id, so the fill gives the same number every time), `read` (what someone typed; the check character over an alphabet of 31 notices every single wrong character and every swap of two neighbours), `new`, `fill` (called in `db._init` after the migrations). The number is a label: it is no secret and proves nothing. The claim code and the certificate stay the identity. `connectors._grant` sends it to the sensor.
- API and data — `serial` in the answers of `POST /connectors`, `GET /connectors` (each entry) and `GET /connectors/overview`. Column `site_connectors.serial`, unique.
- Migrations: 166. No signed file changed (`outer_build.py check`).
- Checks — `test_connector_serial.py`, `test_box.py`, `test_connectors.py` pass; ruff is clean.
- Watch — A sensor that is installed again is a new entry with a new number. The sensor gets the number in the answer to its pairing (`serial`) but does not keep it yet: `connector_enroll.py` is signed.
- Next — The number on the box's screen (`box-setup.sh` is signed), on both installers and in the fleet list.

## 2026-12-28 · Claude · A repair menu on the box's own screen

- Branch `claude/box-repair-screen` · base `30a747c` (`claude/sensor-iso-tests`) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28.
- Feature — A Stratum Sensor on a mini PC can be repaired on site. With a screen and a keyboard, press Enter for a small menu: set the network address, test the connection to Stratum and restart. A failed test shows an error code to read out on the phone; the guide explains each one.
- Feature — New network settings that do not reach Stratum are taken back by themselves unless someone at the box keeps them. Stratum raises an alert when the network settings of a box were changed at its screen.
- How — `box_screen.py` (new, signed, Ubuntu's Python) replaces `screen` in `box-setup.sh` and runs on tty1. Raw terminal without signal keys, console switching locked, no shell, typed text only as IPv4 addresses. A fixed address is `/etc/netplan/70-stratum-address.yaml`; the files before the change wait in `/var/lib/stratum-box/network.before` until it is kept. `box-setup.sh capture CARD` sorts the other cards; `cards()` leaves a fixed address alone. `box_guard.py` reports kept changes as event `network`.
- API and data — none, a new kind in `box_security.KINDS`. Migrations: none.
- Checks — `test_box_screen.py` (new: 10,000 random keys, a power cut before keeping, every error code), `test_box.py`, `test_box_image.py`, `test_site_install.py`, `test_connectors.py`, `test_deploy.py`, `test_hardening.py`, `test_product_name.py` pass; ruff and shellcheck are clean. A virtual machine with Ubuntu 26.04 from its cloud image, with `harden` and `units` of `box-setup.sh`, real keys and a made-up hub: fixed address, wrong router, pulled cable, restart before keeping. `stratum-site` was a stand-in there. Not run: an install from the ISO with this change, a real mini PC, the whole suite.
- Watch — Signed files changed (`box-setup.sh`, `box_guard.py`, `box_screen.py` new in `outer_build.DOCKER`), so `test_the_shipped_install_is_signed_and_current[docker]` fails until Sam signs. Combine with `claude/connector-installers` first, which also moves the box's sysctl file behind Ubuntu's own (Alt+SysRq+B restarts a box without that). A box installed before this keeps its old screen without a menu: its systemd unit is written at install.
- Next — Merge with `claude/connector-installers`, raise the version, Sam signs once. Then an install from the ISO, and the menu on it.

## 2026-12-28 · Claude · The installer checks the network before it erases the disk

- Branch `claude/sensor-iso-tests` · base `74bcba3` (main) · tip is the commit adding this entry. Sam asked on 2026-12-28 for another round of tests of the installer image.
- Fix — The mini PC installer checks first that it has a network, reaches Ubuntu's package server and reaches your Stratum server. If one is missing, it names it on the screen and changes nothing. Before, it stopped with "An error occurred".
- Feature — The guide for the mini PC has a table "If it stops": each message on the screen, and what to do.
- How — `box-check.sh` (new, not signed) is in the kit with the hub's name filled in. The early command in `box-user-data.yaml` runs it after `box-setup.sh check`. It waits up to 60 seconds for a default route.
- API and data — none. Migrations: none. No signed file changed (`outer_build.py check`).
- Checks — `test_box_image.py`, `test_box.py`, `test_app.py` pass; ruff and shellcheck are clean. The unchanged Docker image of the server builds and serves the image through the button; all 830 files of Ubuntu inside match Ubuntu's `md5sum.txt`. Virtual machines with Secure Boot and a software TPM: no cable, a network with no way out, and a hub that is not reachable each stop with their message and leave the disk untouched. With a 64 GB stick and a 16 GB disk the installer took the disk.
- Watch — The check asks `archive.ubuntu.com` on TCP 80 and the hub on TCP 443 without checking its certificate (the claim pins it later). A site that reaches Ubuntu only through a proxy stops here.
- Next — Merge when Sam agrees. Try it on a real mini PC.

## 2026-12-28 · Claude · DNS blocking on the Stratum Sensor

- Branch `claude/sensor-dns-blocking` · base `2957193` (`claude/firewall-threat-feeds`, itself on main `74bcba3`) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28. Not merged.
- Feature — A Stratum Sensor can answer DNS for its site and leave out the names on the threat lists, so a device that asks for a bad name gets no address. It works with any firewall. Turn it on under Security › DNS lookups. It is off until you do, and your clients use it only once your DNS or DHCP server sends them there: the page shows the steps for both.
- Feature — Security › DNS lookups shows which names were blocked and for which device, with Quarantine and Allow beside them, and an alert warns when a site's Stratum Sensor stops answering DNS.
- How — `dns_block.py` is a program of its own beside the connector (Compose profile `dns`, unit `stratum-site-dns`), so a site's names do not depend on the connector or on Stratum. It listens on the private addresses only, sends the site's own domains to the site's DNS servers, blocks names below a listed one and names that lead to one, and answers without blocking while it has no list. `dns_block.Link` in the connector hands it settings and the list `domains` (1,000,000) of `firewall_feeds.py`. `dns_blocking.py` keeps settings and what was blocked. `STRATUM_DNS=1` allows it on a computer; `site-firewall.sh` then opens 53 to private networks.
- API and data: `GET /dns-blocking`, `POST /dns-blocking/settings`, `POST /dns-blocking/allow` (platform administrators). Site settings always hold `dns` (`null` is off), report `dns`. The alert rule `dns` and incidents take both sources.
- Migrations: 165 (`dns_sites`, `dns_status`, `dns_blocked`, `dns_counts`).
- Checks — Whole suite on SQLite: 3,850 passed, 42 skipped, and the two signature tests of `test_outer_build.py` fail as described under Watch. On PostgreSQL 16 the files that touch this change (DNS, lists, connectors, alerts, incidents, history, failover, installs, app), not the whole suite. New: `test_dns_block.py` (31), `test_dns_blocking.py` (10, one from the lists through a real connector link to a UDP client that is blocked, allowed again and still answered with the connector stopped), `tests/dns_blocking_app.py` in Chromium at desktop and phone size. By hand with dig and dnsperf: the Compose service `dns` with 1,000,001 names (45 MB of memory, stored in about a second, 19,000 questions a second from memory with none lost, answering again 1.3 seconds after a restart, not reported by `box_guard.listening`), and the unit written by `site-service.sh` under systemd on Ubuntu 24.04 beside systemd-resolved. That Compose image was the Python base image with only `dns_block.py` and `decoy.py`, because pip could not install through this environment's proxy. Not run: the full site image, a whole install with `STRATUM_DNS=1` on a real computer, Windows DNS forwarding, a real site.
- Watch — **Signed files changed** for the Docker and Linux installs (`dns_block.py`, `Dockerfile.connector`, `compose.connector.yaml`, `site-firewall.sh`, `site-service.sh`, `box-setup.sh`). Their versions are not raised and nothing is built, so that Sam signs once together with the installer work of the sensor box: until then `test_outer_build.py` fails here, and this must not be merged. The code update of a Stratum Sensor has 32 files now, the most that launchers from before 2026-12-26 take: the next new site module needs another way for those. A Stratum box that is already set up does not get `DNS=1` from an update.
- Next — Merge `claude/firewall-threat-feeds` first. Try it at a real site: Windows DNS forwarding, DHCP, and a mini PC.

## 2026-12-28 · Claude · Firewalls read the threat lists from the Stratum Sensor

- Branch `claude/firewall-threat-feeds` · base `74bcba3` (main) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28. Not merged.
- Feature — A Stratum Sensor can offer the threat lists on the site's own network, and your firewall reads them from there and blocks what is on them. FortiGate calls this an external threat feed, Palo Alto an external dynamic list. Turn it on under Security › Threat intelligence, which also shows what to enter on the firewall and which firewall reads the lists.
- Feature — The lists for a firewall leave out your allowlist, big providers, well-known sites and your sites' own internet addresses, and hold the strongest entries first when a firewall takes no more. When Stratum or the internet is away, the Stratum Sensor serves its last complete copy.
- How — `firewall_feeds.run_due` (called by the threat list worker) makes one packed file per list and size and names it by checksum in the site settings (`feeds`). `connector.lists_fetch` downloads it over the hub channel `feeds:<sha256>`; `feed_serve.Server` keeps it on disk and answers on TCP 6516, where `dhcp_role.Listener` hands over a connection that starts with `GET` or `HEAD`. Agents are served as before.
- API and data: `GET /firewall-feeds`, `POST /firewall-feeds/settings`, administrators only. Site settings `feeds`, report `feeds`; older Stratum Sensors ignore the setting and the page says so.
- Migrations: 163 (`feed_sites`, `feed_files`, `feed_status`). `feed_files` is not copied to the fallback database. No signed file changed (`outer_build.py check`).
- Checks — `test_firewall_feeds.py` (14 tests): what goes in and stays out, limits, tenants, the web server on real TLS sockets, and one run from the lists through a real hub and Stratum Sensor to an HTTPS client, with an address allowed in between. The whole suite in four parts on SQLite before main's installer image was merged in: 3,796 passed, 42 skipped, and three that passed on another run alone (a product name since fixed, the mirror test that hears other tests' packets, a temporary folder). After it: the related files on SQLite, and the whole suite on PostgreSQL 16 with Python 3.12: 3,817 passed, 31 skipped, and two token tests in `test_cloudflare_access.py` that depend on the clock and passed alone. `tests/firewall_feeds_app.py` in Chromium at desktop and phone size. 800,000 entries become files in 5 seconds with 110 MB of memory. `ruff check` clean. Not run: the built Docker image.
- Next — Read the lists with a real FortiGate and a real Palo Alto.
- Watch — The code update of a Stratum Sensor now has 31 files (`connector_release`), and launchers in the field refuse more than 32. The certificate is self-signed: a firewall that is set to check certificates refuses it.

## 2026-12-28 · Claude · Every Stratum Sensor in one list, and updates that go to a test group first

- Branch `claude/connector-fleet` · base `74bcba3` (main, 2026.12.28.2) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28.
- Feature — Overview › Stratum Sensors › All sites lists every Stratum Sensor of the organization with its site, health and version, and finds one by name, site, version or serial number.
- Feature — Updates can go to a test group of sites first. The other sites follow by themselves after a time you choose, if the test group ran the version without a problem. You can hold a version back or release it to all sites at once.
- How — `connector_rollout.py` decides for `connector_updates.offer`, `outer_release._may` and the DHCP/DNS agents (`client_identity._follows`). The group is a third value of `remote_sites.updates` (`test`), per site and not per connector, because the standby goes before the active one at a site. A release that passed stays open. An offered connector that does not come back stops it. Without a test group nothing changes.
- API and data — `GET /connectors/overview` adds `rollout`, and `serial` and `policy` per connector. New: `POST /connectors/rollout`, `POST /connectors/rollout/wait`. `POST /connectors/updates` takes `test`.
- Migrations: 168 (was 165 before a clash with `claude/sensor-dns-blocking`) (`organizations.rollout_hours`, `code_since` and `outer_since`, table `connector_rollouts`). No signed file changed (`outer_build.py check`).
- Checks — Whole suite on SQLite: 3,806 passed, 42 skipped. `test_connector_rollout.py`, `test_connector_updates.py` and `test_outer_update.py` also on PostgreSQL 16. `tests/fleet.cjs`, `tests/sensor_update.cjs` and `tests/menu.cjs` in Chromium. ruff clean.
- Watch — Not run: a real release over several real sites.
- Next — Merge when Sam agrees, then choose the test group.

## 2026-12-28 · Claude · Moving visuals: sign-in scenes, 3D diagram, replay

- Branch `claude/animated-visuals` · base `74bcba3` (main) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28.
- Feature — The sign-in page moves. Choose one of nine scenes under Appearance, such as a network that follows the mouse, a solar system, digital rain or a campfire, or keep the artwork still.
- Feature — The network diagram has a 3D view that you can turn with the mouse. It shows devices, access points, links, faults and traffic.
- Feature — History › Interfaces has a Replay: the busiest ports as bars that overtake each other over time, with play, pause and a time slider.
- Feature — A new loading animation, and a menu button that turns into a cross on phones.
- Fix — The network diagram stays smooth on very large sites. Only the busiest links show moving traffic there.
- How — `scenes.js`, `diagram3d.js`, `race.js`, `motion.css`, and `vendor/three.js` (three.js 0.188.0, MIT, read only when 3D is opened). Guide: `docs/animated-visuals.md`. `empty()` in `app.js` shows the loading mark for headings that start with Loading or Reading.
- API and data: only the static files above. Migrations: none. No signed file changed.
- Checks — `test_app`, `test_deploy`, `test_release_notes`, `test_product_name`, `test_history`, `test_diagrams`: 94 passed, 2 skipped. `tests/motion.cjs` (new), `tests/menu.cjs`, `tests/switch_face.cjs`. Frames in headless Chromium without a graphics card: 60 per second for every scene, the 3D view of the demo sites and the replay. Merged with `claude/release-1228` (ec131ed): `CHANGELOG.md` and `releases.js` are taken from it. Every page of the menu opens in the demo without a script error. Not run: the whole Python suite, `tests/browser.cjs`, PostgreSQL, the image build, a real graphics card, Firefox, Safari.
- Watch — Touches `index.html` (three script tags, one style sheet, the menu button, the Appearance dialog), `app.js` (`icons`, `empty`), `diagram.js` and `history.js`.

## 2026-12-28 · Claude · One installer image for a mini PC

- Branch `claude/sensor-iso` · base `1c740cb` (main, 2026.12.27.2) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28.
- Feature — Setting up a mini PC takes one download and one USB stick now. Stratum gives you an installer (ISO) with Ubuntu Server and the Stratum Sensor on it, already set to your server.
- Feature — The installer says on the screen when Secure Boot, UEFI or the security chip is off, and changes nothing then. A stick that was left in does not install again by itself.
- How — `box_image.py` puts the image together during the download from Ubuntu's own image and the recipe `box-image.json.gz`: copied parts, each 8 MB checked by SHA-256, and room for the start menu (`box-grub.cfg`), the answers and the kit. Nothing is stored on the server. Ranges work, so a browser can resume. `box_image_build.py` makes the recipe with xorriso.
- API and data — New: `GET /connectors/box-image`, `GET /connectors/box-image/check`. `GET /connectors/box-kit` stays for servers that cannot reach Ubuntu.
- Migrations: none. No signed file changed (`outer_build.py check`).
- Checks — Whole suite on SQLite: 3,798 passed, 37 skipped, 1 failed. That one (`test_the_linux_updater_checks_what_it_takes`) fails on main too when `test_connector_updates.py` runs before it; its fixture now cleans up, and both files pass together. A virtual machine with Secure Boot and a software TPM, started from the image on a USB stick: installed by itself, restarted into the encrypted disk with the stick still in, nothing listening. The same with Secure Boot off: stopped with the reason on the screen. The button in Chromium at 1280 and 390 pixels. Not run: PostgreSQL (no database change), Docker and joining a server from that virtual machine, a real mini PC, writing a real stick.
- Watch — The server needs `releases.ubuntu.com` on TCP 443 during the download. When Ubuntu 26.04.2 comes out, the image moves to `old-releases.ubuntu.com`, which the recipe names too.
- Next — Merge when Sam agrees. Try it on a real mini PC.

## 2026-12-28 · Claude · No "Read-only polling" label in the menu

- Branch `claude/flat-menu` · base `1c740cb` (main, 2026.12.27.2) with the entry below · tip is the commit adding this entry. Asked for by Sam on 2026-12-28. Not merged.
- Feature — The "Read-only polling" label at the bottom of the menu is gone, because Stratum also makes changes.
- How — The `.mode` element in `index.html` and its styles are removed. Nothing about polling or about who may make changes is different.
- API and data: none. Migrations: none.
- Checks — `tests/menu.cjs`, and pytest `test_app.py test_release_notes.py`.
- Next — Merge when Sam agrees.

## 2026-12-28 · Claude · The menu has no submenus

- Branch `claude/flat-menu` · base `1c740cb` (main, 2026.12.27.2) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28. Not merged.
- Feature — The main menu has no submenus any more. Its eight sections start closed, and opening one shows all its pages.
- How — `index.html` holds every page button directly in its `.nav-group`, in the same order as before. `.nav-sub` and `.nav-single` are gone from `app.js` and `appearance.css`. The pages of the former Infrastructure and Troubleshooting submenus are now named under Network and Operations in the console and the guides.
- API and data: none. Migrations: none.
- Checks — `tests/menu.cjs`, `tests/tenancy.cjs`, `tests/local_ai.cjs`, and pytest `test_app.py test_deploy.py test_automations.py test_setup_guide.py test_release_notes.py`. Whole suite not run: the only Python change is one label in `automation_catalog.py`.
- Watch — A new page is one button directly in its section, never in a nested `details`. `claude/security-alert-marks` edits the Security section and `sumCounts`, which are untouched here.
- Next — Merge when Sam agrees.

## 2026-12-28 · Claude · NOC dashboard rebuilt around what is wrong now

- Branch `claude/noc-overhaul` · base `1c740cb` (main, 2026.12.27.2) · tip is the commit adding this entry. Asked for by Sam on 2026-12-28.
- Feature — The NOC dashboard starts with what needs attention: open issues, failed polls, internet links and an offline connector in one list, worst first, with how long each has lasted.
- Feature — The NOC dashboard shows every device of the site with its state, and the internet link with its latency. Each figure at the top opens the page behind it.
- Feature — The wall display fits one screen without scrolling, and its clock says when its figures are no longer current.
- Feature — Customize can hide the switch traffic on the NOC dashboard.
- Fix — A site with only a wireless controller now gets a NOC dashboard.
- Fix — The NOC dashboard says when issues could not be read.
- Feature — Security alerts nobody dismissed are in the NOC dashboard's list too. Dismissing one clears it there as well.
- API and data — None. `GET /wan` is now also read by the board, once a minute.
- How — `monitor.js`: `problems` joins the sources and drops repeats, `fit` cuts lists on a wall display and counts the rest, `tick` runs the clock. Saved boards keep their switch, name and pins; a board that hid both former lists hides the new one. Ports get a card only when pinned.
- Checks — New `tests/noc.cjs`, `tests/menu.cjs`, `tests/switch_face.cjs`; the board against a local server with one synthetic switch; pytest `test_app.py test_deploy.py test_product_name.py test_release_notes.py`. Whole suite not run, no Python changed. `tests/browser.cjs` still stops at `#console-key`, on main too; its NOC steps were updated but could not be run there.
- Next — Merge together with `claude/security-alert-marks`, which provides `securityOverview.alerts()`. Without it the list has no Security alerts and nothing else changes.
- Watch — Not run: a real site, a real wall screen.

## 2026-12-27 · Claude · Combined release: call quality, and detection that says why it is empty

- Branch `claude/release-1227-2` · base `13e4c59` (main, 2026.12.27.1) with `claude/call-quality` and `claude/detection-chain` · tip is the commit adding this entry. Merged on Sam's words of 2026-12-27. The entries below describe each part.
- Feature — Network › Call quality shows which voice and video calls were bad, minute by minute, and whether the Wi-Fi, a switch or the internet caused it. It works for Microsoft Teams, Zoom, Google Meet, Webex and phones. It is off until an administrator turns it on, reads packet headers only, and needs a Stratum Sensor on Linux that receives a copy of the firewall's traffic.
- Feature — A new alert tells you when three or more people at a site have bad calls for the same reason.
- Feature — When Firewall logs has no security event, the page says why: which security profiles of the FortiGate sent logs, or what to turn on.
- Feature — Websites, applications and lookups that a FortiGate calls dangerous but lets through are now security events. So are names its DNS filter blocks.
- Feature — Threat intelligence and DNS lookups say what they compare and what is missing.
- Fix — A lookup that a FortiGate answered with its block page counts as blocked. It was told as answered.
- Fix — A FortiGate that logs every lookup writes two lines for each. They count as one lookup.
- Migrations: 160 and 161. No signed file changed (`outer_build.py check`).
- Checks — See the release branch: whole suite on SQLite and PostgreSQL, and on Docker with PostgreSQL 17 the upgrade from `7fdebd9` and from `13e4c59`, every page of the built image in Chromium, and Call quality turned on in it.
- Watch — Not run: a real FortiGate, and a real call through a port mirror.

## 2026-12-27 · Claude · Detection says why it is empty, and FortiGate lookups are read right

- Branch `claude/detection-chain` · base `0a3286b` (main, 2026.12.26.7) · tip is the commit adding this entry. Asked for by Sam on 2026-12-27.
- Feature — When Firewall logs has no security event, the page says why: which security profiles of the FortiGate sent logs, or what to turn on.
- Feature — Websites, applications and lookups that a FortiGate calls dangerous but lets through are now security events. So are names its DNS filter blocks.
- Feature — Threat intelligence and DNS lookups say what they compare and what is missing.
- Fix — A lookup that a FortiGate answered with its block page counts as blocked. It was told as answered.
- Fix — A FortiGate that logs every lookup writes two lines for each. They count as one lookup.
- How — `firewall_logs._fortigate` returns an event with `lookup` for a DNS line that is both; `_count_lookup` pairs question and answer by `xid` within a report; `_note_profiles` keeps lines and last time per security profile. New guide `docs/detection-test.md`.
- API and data: `GET /firewalls` has `profiles`, `GET /threat-intel/seen` has `compared`, `GET /dns-lookups` has `firewall`. Migrations: 161 (`firewalls.profiles`). 160 is `claude/call-quality`. No signed file changed.
- Checks — Whole suite on SQLite: 3,709 passed, 42 skipped, one setup error in `test_tunnel.py` under load, which passes alone. The firewall, DNS, intrusion and chain tests also on PostgreSQL 16. `tests/detection_app.py` in Chromium. `ruff check` clean.
- Watch — Not run: a real FortiGate, the built image (no Docker daemon here). A question and its answer that arrive in two reports still count as two lookups.
- Next — Sam runs the test in `docs/detection-test.md`.

## 2026-12-26 · Claude · A Stratum Sensor stays connected when one feature fails

- Branch `claude/sensor-link-solid` · base `0a3286b` (main, 2026.12.26.7) · tip is the commit adding this entry. Sam asked for the link between sensors and the server to be rock solid.
- Fix — A Stratum Sensor stays connected when one feature fails. Before, one report that the server could not use, or one fault in a feature at the site, ended the connection each time it was tried, and the sensor could not be updated either.
- Fix — A busy server no longer makes its Stratum Sensors disconnect and connect again. They wait up to 30 seconds for an answer instead of 10.
- Fix — A Stratum Sensor whose connection hangs restarts it by itself, and restarts the whole program if that does not help.
- How — `connector_hub.exchange`: what keeps a connector alive (heartbeat, version, certificate, updates) comes first; each feature's share then runs in a savepoint (`_share`), and a share that raises one of `UNUSABLE` is rolled back alone and said with `connector.rejected` (`part`, `reason`), once in ten minutes per connector and part. Database errors other than `IntegrityError` and `DataError` still fail the exchange. `connector._channel`: every feature's call goes through `spared` or `spared_wait` (limit `SHARE_SECONDS`). `REPLY_SECONDS` 30 at the site, `SILENCE_SECONDS` 45 on the hub, WebSocket pings every 10 seconds. The wait between tries only starts again from 1 second after `CONFIRM_AFTER` exchanges (`steady`). `connector.Watch` stops a link that did nothing for `STALL_SECONDS` and ends the process after `STALLS` in a row or when the event loop stands still.
- API and data: none. The exchange on the wire is unchanged. Migrations: none. No signed file changed (`outer_build.py check`): `connector.py` reaches every sensor as a code update, with the pairing kept.
- Checks — `test_connector_link_faults.py`, new: a real hub and connector with a TCP proxy between them that resets, goes silent and refuses, and a batch of logs with lines that cannot be stored. 11 pass; 7 of the 10 link tests fail on the code before. The same file inside the built API image (Python 3.12, 11 passed), with `test_tunnel.py` on the first build. The whole suite in four parts on SQLite: 3,715 passed, 42 skipped, and `test_internet.py::test_malformed_and_out_of_range_blocks_are_left_out` could not remove its temporary folder once (passed alone). The whole suite on PostgreSQL 16 (a local server behind a stand-in for `pgserver`): 3,725 passed, 31 skipped, 1 failed: `test_intrusion.py::test_reads_only_what_a_mirror_sent`, which reads packets from a socket and uses no database, and passed three times alone. The connector of 2026-12-24 (`944a43c`) as its own process against this hub: connects, and recovers from a reset and from silence. Before the change, measured: a reset healed in 5 seconds, 40 seconds of silence or refusal in 4 to 26.
- Watch — A dropped share is acknowledged like a stored one, so the site does not send it again. A batch of logs is the exception: `connector_hub._logs` halves it until the lines that cannot be stored stand alone, drops those (at most `UNUSABLE_LINES`, then the rest of the batch) and stores the others. The System log says how many.
- Watch — Not run: a real Cloudflare Tunnel, a real mini PC, Windows. `leave` ends the process with `os._exit(1)` and relies on the service manager; the Windows failure actions were read in `windows/installer.py`, not tried.
- Next — The page of a sensor could list dropped parts (needs a column). The hub keeps the last `outer_*` values of a sensor that stops reporting them, and `site-service.sh` waits six hours after a passing failure (signed).

## 2026-12-26 · Claude · Voice and video call quality

- Branch `claude/call-quality` · base `7fdebd9`, brought up to `0a3286b` (main, 2026.12.26.7) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26. Not merged.
- Feature — Network › Call quality shows which voice and video calls were bad, minute by minute, and whether the Wi-Fi, a switch or the internet caused it. It works for Microsoft Teams, Zoom, Google Meet, Webex and phones. It is off until an administrator turns it on, reads packet headers only, and needs a Stratum Sensor on Linux that receives a copy of the firewall's traffic.
- Feature — A new alert tells you when three or more people at a site have bad calls for the same reason.
- How — `packet_probe.CallMeter` counts loss, jitter and cuts per minute, stream and direction on the reader that intrusion detection already uses (`ALL`). With calls alone, the kernel filter passes UDP and GRE only. `call_quality.py` puts streams into calls, judges them in the poll process, and names the cause from `wifi_health`, `client_places`, `link_state`, `site_pings`, `wan_links` and other calls at that time.
- API and data: `GET /calls`, `GET /calls/{id}`, `POST /calls/settings`, `POST /calls/clear`, administrators only. Alert kind `calls`, history kind `calls`, incident hook. Connector config `decrypted.calls`, report `batch.calls` and `status.calls`; older connectors ignore the setting and the page says so.
- Migrations: 160 (`call_sites`, `calls`, `call_minutes`). No signed file changed.
- Checks — The whole suite on SQLite on top of 2026.12.26.7. Made-up Teams, Zoom, TURN and phone packets through the meter and real sockets, every cause on SQLite and PostgreSQL 16, the related suites on both, and the page in Chromium at desktop and phone size with made-up calls. The meter takes under 4 microseconds per voice packet.
- Next — A real Teams, Zoom and phone call through a port mirror.
- Watch — A Docker or box install whose capture service is older reports `old` until the capture line runs once. Calls over TCP, and calls that never pass the firewall, are not seen. The way from the firewall to the client is judged by Wi-Fi health only.

## 2026-12-26 · Claude · Combined release: safer sign-in, passkeys, and sensors that update again

- Branch `claude/release-1226-7` · base `7fdebd9` (main, 2026.12.26.6) with `claude/sensor-update-button` and `claude/sign-in-hardening` · tip is the commit adding this entry. Merged on Sam's words of 2026-12-26. The entries below describe each part.
- Feature — Sign in with Face ID, a fingerprint, Windows Hello or another passkey instead of a password and code.
- Feature — Stay signed in on a phone or computer you choose, for 14 days. An administrator can set 1 to 90 days or turn it off. Such a device asks for a passkey or password before the first change after a break.
- Feature — Your account lists the devices you are signed in on. Sign out one of them, for example a lost phone, and its alerts stop too.
- Feature — Strangers who guess at your password can no longer lock you out on a browser where you signed in before.
- Feature — The sign-in page warns when the connection is not encrypted and links to the secure address.
- Feature — New passwords made of common words, years or your username are refused. Passwords in use keep working.
- Feature — Overview › Stratum Sensors has an Update button on each sensor that is behind, and says when an installer has to be run by hand. A sensor that matches the server now carries the server's version number.
- Fix — Sign-in cookies are tied to Stratum's exact address. Everybody who uses the https address signs in once more after this upgrade.
- Fix — Sign-in limits can no longer be avoided with made-up or IPv6 addresses.
- Fix — Newer security libraries on the server, including the one that reads Microsoft and Duo sign-ins. Every package is now checked against a known fingerprint when the server is built.
- Fix — The Linux service of a Stratum Sensor updates by itself again. After an update of the sensor's code it stopped telling Stratum which service it runs, until it was restarted, so it was never offered a new one.
- Fix — A Stratum Sensor no longer stays on "Patch requested" while an update is being installed or has failed. The page says what is happening and what to do.
- Migrations: 159. No signed file changed (`outer_build.py check`).
- Checks — See the release branch: whole suite on SQLite and PostgreSQL with the packages of `requirements.lock`. On Docker with PostgreSQL 17, from `7fdebd9`: upgrade and forced rollback, each followed by a sign-in with a weak old password and with two-step sign-in, and a stored device password that still decrypts. Every page of the built image in Chromium.
- Watch — Not run: a real Cloudflare Tunnel, Microsoft or Duo sign-in, a real Linux sensor, HA, Helm.

## 2026-12-26 · Claude · Linux sensors update their service again, and the page says why an update waits

- Branch `claude/sensor-update-button` · base `7fdebd9` (main, 2026.12.26.6) · tip is the commit adding this entry. Found on sam's Linux service sensor, installed at 2026.12.24.3 and never updated since.
- Fix — The Linux service of a Stratum Sensor updates by itself again. After an update of the sensor's code it stopped telling Stratum which service it runs, until it was restarted, so it was never offered a new one.
- Fix — A Stratum Sensor no longer stays on "Patch requested" while an update is being installed or has failed. The page says what is happening and what to do.
- Feature — Overview › Stratum Sensors has an Update button on each sensor that is behind, and says when an installer has to be run by hand. A sensor that matches the server now carries the server's version number.
- How — The launcher swaps modules in one process: `outer_update` came fresh from the release, the installed `outer_linux` stayed bound to the one before, so `outer_update.FILES` had no `native` and `connector.outer_ready` set up no courier. It reloads `outer_linux` now. `outer_release.describe` shows an offer under way before a request, and `refused` lets Update send an offer again that the site did not take.
- API and data: `GET /connectors/overview` also has `update_note`. Migrations: none. No signed file changed (`outer_build.py check`): the fix is in `connector.py`, which every sensor takes from the server.
- Checks — The signed 2026.12.24.3 Linux files against this server on loopback, through the code update: no offer before (133 exchanges), handed to the updater 8 seconds after the start with the fix. `tests/sensor_update.cjs` in Chromium. The connector, outer install, tunnel, relay, deploy and app tests on SQLite, and `tests/connector_install.py`.
- Watch — Not run: a real Linux sensor going by itself from one signed service to the next with this fix. After a passing failure the updater at a site waits six hours whatever Stratum sends (`site-service.sh`, signed), so the page names `sudo stratum-site update`.
- Watch — Installs from before 2026.12.24.7 behind Cloudflare cannot run `stratum-site update`. Run the install line for Linux again there; it keeps the pairing and needs no code.

## 2026-12-26 · Claude · Safer ground under sign-in

- Branch `claude/sign-in-hardening` · base `7fdebd9` (main, 2026.12.26.6) with `claude/stay-signed-in` merged, so it replaces that branch in the next release · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Feature — Strangers who guess at your password can no longer lock you out on a browser where you signed in before.
- Feature — The sign-in page warns when the connection is not encrypted and links to the secure address.
- Feature — New passwords made of common words, years or your username are refused. Passwords in use keep working.
- Fix — Newer security libraries on the server, including the one that reads Microsoft and Duo sign-ins. Every package is now checked against a known fingerprint when the server is built.
- Fix — Sign-in cookies are tied to Stratum's exact address. Everybody signs in once more after this upgrade.
- Fix — Sign-in limits can no longer be avoided with made-up or IPv6 addresses.
- How — `security.cookie`, `cookie_name`, `known_device`, `client_ip`, `guessable`. Read a sign-in cookie only through `security.cookie(request, name)`: over https its name starts with `__Host-`.
- API and data — `GET /auth/providers` has `secure_url`; `GET /system/posture` can report `plain-http` and `two-step-off`. Migrations: none besides 159 of the merged branch.
- Checks — Whole suite on SQLite: 3,693 passed, 42 skipped, 8 failed because the tests assumed equal packages on server and connector or an older function; those are changed and pass. `test_hardening.py` and `test_signin.py` on PostgreSQL. `tests/phone_app.py` and `tests/signin_app.py` in Chrome, and a sign-in over https, localhost and plain http. The image was built from `requirements.lock` and answers with a read-only file system. `ruff check` clean, `pip-audit` finds nothing. Not run: HA, Helm, the Windows workflow (changed: it installs the server packages after both MSIs are built), a real Cloudflare Tunnel or identity provider.
- Watch — `requirements.txt` no longer includes `requirements-connector.txt`: the server is ahead of the connector (cryptography 51.0.1, 50.0.2). After a change, make `requirements.lock` again (the command is in `requirements.txt`). No signed file changed.
- Next — cryptography 51 for the connector with the next signed build.

## 2026-12-26 · Claude · Stay signed in, and passkeys

- Branch `claude/stay-signed-in` · base `dcb133c` (main, 2026.12.26.4) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26. For the release after 1226.
- Feature — Stay signed in on a phone or computer you choose, for 14 days. An administrator can set 1 to 90 days or turn it off.
- Feature — Sign in with Face ID, a fingerprint, Windows Hello or another passkey instead of a password and code.
- Feature — A device that stayed signed in asks for a passkey or password before the first change after a break.
- Feature — Your account lists the devices you are signed in on. Sign out one of them, for example a lost phone, and its alerts stop too.
- How — `api.who` refuses a change from a locked session with 403 and `confirm`; `signin.OPEN` lists what stays possible. `start_session` now takes the request.
- API and data — `POST /auth/passkey`, `/auth/passkey/options`, `/account/confirm`, `/account/confirm/options`, `/account/passkeys`, `/account/passkeys/options`, `/account/passkeys/remove`, `/account/sessions/end`, `GET /account/confirm`, `GET` and `POST /settings/stay-signed-in`. `POST /login` takes `keep`. New dependency `webauthn` 3.1.0 (server image only).
- Migrations: 159 (`passkeys`, `passkey_challenges`, `signin_settings`, columns in `sessions`, `users`, `push_phones`).
- Checks — After merging `dcb133c`: whole suite on SQLite, 3,684 passed, 42 skipped. `test_signin.py`, `test_mobile.py`, `test_hardening.py` on PostgreSQL 16. `tests/phone_app.py` and `tests/signin_app.py` in Chromium. `ruff check` clean. Not run: image, Helm and Docker checks.
- Watch — Accounts from single sign-on keep their access on such a device until the limit when they are blocked only at the provider. No signed file changed.
- Next — Merge into the next release when Sam agrees. Try a passkey on a real iPhone at Sam's address.

## 2026-12-26 · Claude · Security pages compare with the threat lists faster

- Branch `claude/faster-threat-matching` · base `f80c7d3` (main, 2026.12.26.5) · tip is the commit adding this entry.
- Fix — Security pages open much faster on a busy network. Stratum compared all traffic of the last 7 days with the threat lists from scratch each time a page or the menu asked.
- How — `threat_feeds.Store._known` keeps the answers per address and name until the revision of the lists moves (at most `REMEMBER` each, per process). On PostgreSQL `_among` passes all values as one array instead of parts of 400, so a table is read once. `threat_sources.shared` looks a name up instead of trying every provider.
- API and data: none. Migrations: none. No signed file changed.
- Checks — Made-up data on PostgreSQL 17: 400,000 firewall rows and 400,000 DNS rows with 160,000 addresses and 300,000 names, 200,000 flow rows, 1.6 million list entries. `GET /suspicious` for one site: 51 s before, 10 s the first time after a list changed, 3 to 4 s after that. `scan` returns the same rows as before. The threat list, Suspicious clients, DNS lookups, Incidents, Automatic quarantine, separation and intrusion tests on SQLite and PostgreSQL.
- Watch — The answers take about 100 MB per process at the limit. A list that changes empties them.

## 2026-12-26 · Claude · The console works again after the upgrade

- Branch `claude/release-1226-5` · base `dcb133c` (main, 2026.12.26.4) · tip is the commit adding this entry. Sam's server had the fault; Sam asked to ship the fix on 2026-12-26.
- Fix — The menu and pages open again. One script of the console was missing from the server's package in 2026.12.26.4, so every click stopped with an error.
- How — `sensor.js` was not in a `COPY` line of `Dockerfile`: `/sensor.js` answered 500 and `sensorView` was not defined. `test_api_image_contains_every_file_that_the_console_loads` compares what `index.html`, `mobile.html`, `api.py` and `connector_hub.py` name with `Dockerfile` and `.dockerignore`.
- API and data: none. Migrations: none. No signed file changed.
- Checks — The built image in Docker, not the source tree: every page of the menu opened in Chromium without an error, and `./stratumctl upgrade` from `dcb133c` with the one-line repair (`FROM stratum-api`, `COPY sensor.js`) already applied. `test_deploy.py`, `test_app.py`, `test_release_notes.py`, `test_outer_build.py`.
- Watch — A browser check from the source tree does not see what the image lacks. Check a release against the image.
- Next — `threat_feeds.scan` is slow with many different addresses and names (measured with made-up data); a faster one follows.

## 2026-12-26 · Claude · Combined release: Security pages, incidents, Stratum Sensors and the on-site box

- Branch `claude/release-1226-4` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Merged on Sam's request of 2026-12-26. The entries below describe each part.
- Feature — Site connectors are now called Stratum Sensors, with a logo of their own. Installed ones keep working and need nothing.
- Feature — The main menu starts closed and has 8 sections instead of 10. A closed section shows how many problems its pages count.
- Feature — Security › Overview shows every Security page of a site in one list: what needs a look, what works and found nothing, and what cannot see anything yet.
- Feature — Overview › Incidents puts alarms that belong together into one incident per site, says why each event is there, and keeps notes and a history. A new alert rule sends one alert per incident; it is off until you add it to a site.
- Feature — Security › Threat intelligence reads 36 public lists of known bad addresses, domains, web addresses and files instead of 5, compares everything Stratum sees with them, and lets you look something up. Nothing about your network is sent out.
- Feature — Security › DNS lookups shows which client asked your Windows DNS server for which name, compares every name with the threat lists, and can raise an alert. Lookups are kept for 7 days unless you change it, and only administrators see them.
- Feature — Security › Exposure scan shows what a site has open to the internet, and what is open and weak on the site's own network, each with what to do. Scans can repeat, and new devices are listed.
- Feature — Security › Decoys: the computer of a Stratum Sensor can pretend to be a file share, an old sign-in page and Telnet. Any connection shows that somebody looks around in the network. A password typed there is never stored or sent.
- Feature — A Stratum Sensor on Linux finds a second DHCP server, a false gateway and unknown switches from its own network port. No switch has to send syslog.
- Feature — Security › Intrusion detection sets up a port mirror (SPAN) on the switch, with a review, approval and read-back, so that a spare network card of the Stratum Sensor gets everything that goes to and from the firewall.
- Feature — Troubleshooting › Ping and traceroute also traces the way from a site to a device: every router in between and where the way ends.
- Feature — When a site's internet drops, its Stratum Sensor keeps the logs on its own disk, encrypted for your server only, and sends them after it reconnects. Up to 10 GB or 14 days.
- Feature — Click a Stratum Sensor to see its system status: processor, memory, disk, version, and whether each of its jobs runs and receives anything. A full disk, a wrong clock or a failed update can send an alert.
- Feature — A mini PC with Ubuntu Server becomes a site's Stratum Sensor from a USB kit: it installs itself, encrypts its disk, shows a claim code, and joins the site where you enter that code. It has no accounts and no remote login, and reports tampering.
- Fix — No switch password can be kept at a site any more. Remote ChangeGuard, which used an account typed into a file there, is gone. Use Apply to switch or Configure, which sign in from the server.
- Fix — An upgrade that goes wrong can be undone on PostgreSQL 13 to 16 too. Restoring the backup failed there, and Stratum stayed stopped.
- Fix — A threat list that cannot be downloaded keeps its last good copy, and one that comes back empty or much smaller is not believed for 7 days.
- Fix — Names, warnings and alerts of one site no longer reach people who may only see another site of the same organization, also when both sites use the same private addresses.
- Fix — Suspicious clients no longer reports ARP spoofing or a cloned MAC address when two sites use the same address range, or when a laptop is carried from one site to another.
- Fix — A quarantine that waits for approval no longer changes a switch port when the client has left that port in the meantime.
- Fix — Three faults in ACL plans: a SONiC table that already exists, an entry that moves to another number, and extended entries for a standard list.
- Fix — When the memory of a Stratum Sensor was full, messages that had not been sent yet could be dropped as if they had arrived.
- How — `updater.portable_dump` turns pg_dump 17's `transaction_timeout` line into a comment. `dns_lookups` uses `threat_feeds.match_*` directly. `incident` is in `alert_channels.UNIQUE`.
- Migrations: 147, 148, 150 to 153 and 155 to 157.
- Checks — On `6cce79d`, whole suite: SQLite 3,667 passed, 42 skipped; PostgreSQL 3,677 passed, 31 skipped. Five failures waited for the signatures and pass on the signed commit; one was a random id in `test_synthetics.py`, corrected. `./stratumctl upgrade` from `f04b45d` on Docker with an external PostgreSQL 17: upgrade and forced rollback kept all rows. The Windows workflow passed on `2dd362c`. Not run: the signed MSIs on a computer, real switches, real sites.
- Watch — When an upgrade that starts from 2026.12.26.3 or older has to be undone on PostgreSQL 13 to 16 before the new images are built, the old updater still makes a backup that cannot be restored there.

## 2026-12-26 · Claude · Signed installers 2026.12.26.20

- Branch `claude/signed-1226-20` · base `ea01363` (`claude/release-1226-4`) · tip is the commit adding this entry. The Windows installers are built from `6cce79d`, and sam signed `windows`, `docker` and `native` on 2026-12-26.
- API and data — none. Migrations: none.
- Checks — `outer_build.py check` is clean. Workflow run 52003238509 on `2dd362c` passed in all four jobs: install, pairing, upgrade from 0.1.0, the agent beside the sensor and its removal alone, hub restart, revocation, uninstall, DNS lookups on Windows Server 2022 and 2025. It built its own MSI from the same source. Not run: these exact MSIs on a computer, an automatic update to them.
- Watch — A change to any file in `outer_build.inputs()` needs a new version, build and signature.

## 2026-12-26 · Claude · What the Windows install check showed for 2026.12.26.20

- Branch `claude/windows-install-check-2` · base `6cce79d` (`claude/release-1226-4`) · tip is the commit adding this entry. Only `windows/verify_install.py`: no signed file.
- How — The check read the agent's progress file as a standard user. An agent that is refused reads no leases and writes none, so the file was missing. The check now puts one there.
- API and data — none. Migrations: none.
- Checks — Workflow run 51987725123 on `6cce79d`, once, with Sam's approval. Passed on real Windows: install, pairing, the signed release and its trial, listeners and firewall rules, upgrade in place from 0.1.0 with its profile kept, the agent's service beside the connector, uninstall, and DNS lookups on Windows Server 2022 and 2025. `verify` and `upgrade` then stopped at the missing file. Not reached: removing only the agent, a hub restart in `verify`, revocation, and the checks after the uninstall that nothing is left.

## 2026-12-26 · Claude · Checks before signing the installers of 2026.12.26.20

- Branch `claude/release-1226-check` · base `40a51cc` (`claude/release-1226-4`) · tip is the commit adding this entry. `connector_runtime.py` changed: the Docker, Linux and Windows installers have to be built after this.
- How — `connector_runtime.MAX_FILES` is 64. It was 32, and a release now carries 30 files: a launcher refuses a release with more than its limit. `test_a_release_fits_the_launchers_in_the_field` keeps releases at 32, because launchers in the field keep that limit until they have a newer signed install.
- How — `test_site_firewall.py` (Windows only) knew neither the app's entry in Installed apps nor the updater service, both there since 2026.12.24.1.
- API and data — none. Migrations: none.
- Checks — On `40a51cc` with rebuilt packages: `tests/site_service_lab.py` with real systemd, `tests/site_update_lab.py` with sh and PowerShell on real Docker, `tests/connector_install.py`. Connector 0.1.0 and the one of `f04b45d` took this release from a hub on loopback; 0.1.0 then went on with the new launcher. A stop in the middle of a trial starts the trial again. Both MSIs built on Windows, `verify_tray.py` on both. Not run: installing or upgrading these MSIs.
- Watch — `outer_build.py build docker` and `native` have to run again after the last change to a file in `outer_build.inputs()`, before anyone signs.

## 2026-12-26 · Claude · DNS lookups per client

- Branch `claude/dns-lookups` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Feature — Security › DNS lookups shows which client asked your Windows DNS server for which name. The DHCP/DNS agent on the server reads it, starts by itself after the upgrade and changes nothing on the server.
- Feature — Every name is compared with the threat lists. A client that asks for a malicious name is listed with the reason, how serious it is, and whether it got an address. When a list changes, the last 7 days are checked again.
- Feature — A new alert says when a client looks up a malicious name. What is normal can be marked as expected.
- Feature — A client's profile shows what the client looked up.
- Feature — Reading can be turned off per DNS server, and what is stored can be deleted. Only administrators see lookups, and they are kept for 7 days unless you change it.
- How — `dns_watch.Session` reads events 257 and 258 of Microsoft-Windows-DNSServer in a tracing session of its own (ctypes). `dhcp_role.Collector` sends sums, the hub asks for them with `link["q"]`. `dns_lookups.take` stores them. `dns_watch` is in `connector_release.ADDED`, so installed agents get it with the signed release.
- API and data — `GET /dns-lookups`, `GET /dns-lookups/summary`, `POST /dns-lookups/log`, `/threats/{id}`, `/servers/{id}`, `/servers/{id}/clear`. Alert kind `dns`. History kind `dns`.
- Migrations: 148 (`dns_lookups`, `dns_threats`, four columns in `dhcp_servers`).
- Checks — Whole suite on SQLite: 3,370 passed, 40 skipped; `incident_events` was added after it, with `test_dns_lookups.py` run again. `test_dns_lookups.py` and `test_client_identity.py` on PostgreSQL 16. `windows/verify_dns_lookups.py` on Windows Server 2022 and 2025 with a real DNS server. The page in Chromium at 1376 and 390 pixels. Image, Helm and Docker checks not run.
- Watch — `threat_feeds.py` is untouched. `dns_lookups` uses `match_domains`, `match_ips` and `revision` of `claude/threat-intel-all` when they exist, else `threat_feeds.load`. `dns_lookups.flagged` is there for `threat_feeds.scan`, `incident_events` for `claude/incidents`. The workflow *Windows site connector* is disabled on GitHub (by hand, since 2026-12-19), so its new job `dns-lookups` runs only when somebody enables it. No signed file changed.
- Next — Merge when Sam agrees. Look at it on a DNS server in production. The branch `claude/dns-lookups-windows-test` was for one test and can be deleted.

## 2026-12-26 · Claude · Simpler main menu

- Branch `claude/simplify-menu` · base `f04b45d` (main) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26. Not to be merged until Sam says so.
- Feature — The main menu starts closed. Open a section to see its pages. It stays open in that tab until you log out.
- Feature — Fewer sections in the menu: 8 instead of 10, with related pages in submenus such as Internet and VPN, Infrastructure, and Troubleshooting. Security is laid out as before.
- Feature — A closed section shows how many problems its pages count, and is highlighted when it holds the page you are on.
- Fix — On a phone, the site map no longer shows through the open menu.
- How — Markup in `index.html`, code at `openGroups`, `revealPage` and `sumCounts` in `app.js`. Open sections are in sessionStorage (`stratum.menu`); the old `stratum.more-*` values are no longer read. Any visible `<small>` count in a menu button is added to its closed section, except the ids in `uncounted`.
- API and data: none. Migrations: none.
- Checks — `tests/menu.cjs` (new), `tests/tenancy.cjs`, `tests/local_ai.cjs`, and pytest `test_app.py test_deploy.py test_setup_guide.py test_release_notes.py`: pass. Whole suite not run, no Python changed. `tests/browser.cjs` stops at `#console-key`, on main too, before most menu steps; it opens closed sections through `tests/open_menus.cjs` now.
- Watch — `claude/security-overhaul`, `claude/dns-lookups` and the threat intel, exposure and incidents work add buttons to Security: when merging, keep their buttons in a flat Security section and this branch's `<summary>`. A count of a new overview that adds up other counts belongs in `uncounted`. Browser tests that click a menu page need `openMenus(page)`.
- Next — Merge with the Security work when Sam agrees.

## 2026-12-26 · Claude · Threat intelligence: every credible free list, kept in the database

- Branch `claude/threat-intel-all` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26, with a catalog of 163 sources and 111 MISP feeds and a design brief he uploaded. Not merged: Sam merges it with the Security work.
- Feature — New page Security › Threat intelligence. Stratum now reads 36 public lists of known bad addresses, networks, domains, web addresses, files and TLS fingerprints, about 1.6 million entries, instead of 5 lists.
- Feature — Everything Stratum sees is compared with the lists: firewall logs, DNS lookups, flow records, VPN sign-ins and each site's own Internet address. "Seen on your network" shows who touched what, strongest first.
- Feature — Look something up: type an address, a domain, a web address or a file hash and see which lists hold it. Nothing leaves your server.
- Feature — Each list shows what it finds, how many entries it holds, when it was last read and its terms. Lists that are not allowed for commercial use stay off until a platform administrator turns one on.
- Feature — Keys for abuse.ch, AbuseIPDB and AlienVault OTX add more lists. An allowlist keeps your own domains and networks from ever matching.
- Feature — "Every known source" lists 163 sources and 111 MISP feeds that were reviewed, and says for each why it is read or not: paid, needs an account, terms, sends your data elsewhere, or nothing to compare.
- Feature — Fewer false alarms: well-known sites, big providers and whole domain endings such as co.uk are never flagged because a list names them by mistake. Lists of scanners and Tor exits only add context to other findings.
- Fix — A list that cannot be downloaded keeps its last good copy for 30 days, and a list that comes back empty or much smaller is not believed for 7 days.
- How — `threat_sources.py` is the catalog (`Feed`, terms, parsers that yield `(kind, value, label)`). `threat_feeds.py` stores one row per entry and list, replaces a list through a temporary table so only differences are written, and looks values up with indexed queries; only networks are held in memory. Each list has its own schedule and digest. `parser="misp"` reads a MISP feed from its manifest (Infoblox, CIRCL). The guard list (kind `good`, Majestic top 10,000) drops a domain hit whose matched entry is a well-known site itself. `public_suffix_list.dat.gz` is vendored unchanged.
- API and data — New: `GET /threat-intel`, `/threat-intel/summary`, `/threat-intel/seen`, `/threat-intel/lookup`, `/threat-intel/directory`, `POST /threat-intel/refresh`, `/threat-intel/settings`. The `/suspicious/feeds` routes keep working. For other modules: `match_ips`, `match_domains`, `match_urls`, `match_hashes`, `describe`, `alerting`, `revision`, `incident_events(c, tenant, since, until)`. `scan` rows also carry `first`. Settings and keys stay in `threat_intel` rows; the old `feed:<id>` rows are deleted.
- Migrations: 147 (`threat_indicators`, `threat_sources`, delete of `threat_intel` rows named `feed:%`). Both tables are in `dbfailover.NOT_MIRRORED`.
- Checks — Whole suite on SQLite: 3,371 passed, 40 skipped. `test_threat_feeds.py` (18 tests, mocked downloads), `test_suspicious.py` and `test_auto_quarantine.py` on PostgreSQL 16 too. `ruff check .` clean; mypy clean for the two new modules. Read from the Internet into SQLite and PostgreSQL: 12 lists, 1,648,906 entries, first download 36 seconds on SQLite, an unchanged refresh 4 seconds, 10,000 names compared in 0.1 to 0.2 seconds. The page in Chrome at 1440 pixels on a local server with those lists and made-up traffic. Not run: the other free lists against their real hosts (the test machine could not reach them), any list that needs a key, the CIRCL feed, a real firewall.
- Watch — The first refresh after the upgrade downloads everything again, about a minute, and the database grows by 200 to 300 MB. `BEACON` is still only botnet and malware infrastructure, so automatic quarantine acts on no more than before. Lists built from web addresses flag the site of a bad page, because logs only show names; the guard list, the provider list and the Public Suffix List keep that safe. Matches are not stored: they are found again from the logs. The connectors for abuse.ch exports, AbuseIPDB and OTX were written from documentation and never run with a real key. `claude/security-overhaul` reorders the same menu lines in `app.js` and `index.html`.
- Next — Merge when Sam agrees. See the Threat intelligence paragraph in `docs/agents/NEXT.md`.

## 2026-12-26 · Claude · An old "expected" mark counts only at its own site

- Branch `claude/security-overhaul` · on top of `fa031b9` · tip is the commit adding this entry.
- Fix — Marking a suspicious client as expected at one site no longer hides the same finding at another site of the organization, and its note is no longer shown there. This now also holds for marks made before this release.
- How — Found by the thread that checks separation of sites. `suspicious._mark` takes a mark under the id from before ids named the site only when the switch stored with it (`suspicious_expected.device`) is at the finding's site; `evaluate`, `payload` and `reset_expected` use it, and a reset deletes only the marks of that site.
- Migrations: none. No signed file changed.
- Checks — `test_suspicious.py` on SQLite and PostgreSQL, `test_auto_quarantine.py` on SQLite. The new test fails on the code before. The whole suites ran on `b67e309`, before this change.

## 2026-12-26 · Claude · Security overview can show Decoys

- Branch `claude/security-overhaul` · on top of `69cb1f4` · tip is the commit adding this entry.
- Feature — Security → Overview can show a line for Decoys once that page exists.
- How — `security_overview.js` asks `GET /decoys/summary` only when the console has a page with id `decoys` (`claude/decoy-services`). `docs/security-overview.png` shows the menu in its kept order.
- Migrations: none. No signed file changed.
- Checks — The whole suite on PostgreSQL (`STRATUM_TEST_POSTGRES=1`, Python 3.12, pgserver): 3,375 passed, 29 skipped, none failed. On SQLite: 3,364 passed, 40 skipped. Both ran on `b67e309`; after the two small commits since, `test_app.py` and `test_release_notes.py` on SQLite and the overview in Chromium.
- Next — Waits for sam, who merges the Security work together. The optional overview lines (Threat intelligence, DNS lookups, Exposure scan, Incidents, Decoys) are written against what those branches announced and need one look in a browser once each is merged.

## 2026-12-26 · Claude · The Security menu keeps its order

- Branch `claude/security-overhaul` · on top of `b67e309` · tip is the commit adding this entry.
- Fix — The Security menu is in the order it had before, with Overview added as its first entry. The earlier entry below moved the pages; sam asked to keep the layout as it is.
- Feature — Security → Overview can show a line for Exposure scan and for Incidents once those pages exist.
- How — `index.html` only: the ten buttons are in the order of main `f04b45d`, and `sec-overview` stands before them. `security_overview.js` asks `GET /site-scans/summary` and `GET /incidents/summary` only when the console has a page with id `exposure` or `incidents` (`claude/site-scanning`, `claude/incidents`).
- Migrations: none. No signed file changed.
- Checks — `test_app.py`, `node --check`. The whole suite on SQLite passed on `b67e309` (3,364 passed, 40 skipped).
- Watch — `claude/simplify-menu` owns the menu markup and leaves the inside of Security alone.

## 2026-12-26 · Claude · Security overview, and four faults found by reading the Security code

- Branch `claude/security-overhaul` · main `f04b45d` (2026.12.26.3) merged in · tip is the commit adding this entry. The first commit of the branch (`a7b592b`) had the overview and the ARP fix.
- Feature — **Security → Overview** shows every Security page of a site in one list: what needs a look, what works and found nothing, and what cannot see anything yet because nothing arrives or it is not set up.
- Feature — The counts beside the Security pages in the sidebar fill in by themselves after sign-in. Before, each one appeared only after its page was opened.
- Feature — The Security menu starts with the pages that find threats, then CVEs, port security and firewall pages.
- Fix — Suspicious clients no longer reports ARP spoofing or a cloned MAC address when two sites use the same address range, or when a laptop is carried from one site to another. It showed in reports, the AI review and the read API when all sites were read together.
- Fix — An administrator of one site can watch a client on a threat list again after marking it as expected.
- Fix — A quarantine that waits for approval no longer changes a switch port when the client has left that port before the approval. It says so and asks to start again where the client is now.
- Fix — An ACL plan for a SONiC table that already exists no longer fails when the list has no port match or only remarks.
- Fix — An ACL plan that moves an entry to another sequence number removes the old entry first, so the switch does not refuse the new one as a duplicate and end up with neither.
- Fix — An ACL plan refuses to write extended entries into a list the switch holds as a standard ACL, with a message that says why.
- How — `suspicious.gather` keyed its MAC and ARP tables by address alone; they are now per site, and the ids of those findings end in `@site`. What was marked as expected under the old id still counts (`_before`). `security_overview.js` asks the pages' own addresses; no new API beside the script route.
- How (second pass) — `quarantine.refused` reads the client's place again for an approved start (`_place`, same device and port, seen within `LIVE`); `_port_problem` compares neighbour ports with `impact.same`. `acl.render_cisco` collects the changed entries, puts the removals of moved entries first (`_body`), and stops on `existing.kind == "standard"`; `render_sonic` used a loop variable (`ports`) where it meant the attached ports. The overview has an optional Exposure scan line that asks `GET /site-scans/summary` only when a page with id `exposure` exists (`claude/site-scanning`).
- Read line by line with no fault found: `lan_threats.py`, `firewall_rules.py`, the guards of `auto_quarantine.py`, the ACL parsers, CVE matching in `threat_intel.py` (`cpe_version`, `covers`, `_scan`, `report`, `priority`), and escaping in `cves.js`, `quarantine.js`, `firewall_rules.js`.
- API and data — `GET /security_overview.js`. Finding ids of `mac_two_ports`, `ip_two_macs` and `mac_many_ips` changed form.
- Migrations: none (149 was reserved for this branch and is free again). No signed file changed.
- Checks — The Security tests on SQLite (suspicious, DHCP and ARP, quarantine, automatic quarantine, threat lists, CVEs, intrusion, decrypted, firewall rules, ACLs), `test_app.py`, `test_deploy.py`. All Security pages opened in Chromium against a server with made-up findings. After merging main: the whole suite on SQLite, 3,364 passed and 40 skipped. On PostgreSQL `test_quarantine.py` and `test_acl.py` passed; the whole suite on PostgreSQL was still running when this was written. Each new test fails on the code before its fix.
- Next — See the Security overhaul line in docs/agents/NEXT.md.
- Watch — `index.html` (Security menu order) and `app.js` (`securityPages`, `titles`) are also changed by `claude/threat-intel-all`, `claude/dns-lookups` and `claude/intrusion-any-traffic`.

## 2026-12-26 · Claude · Traceroute from a site's connector

- Branch `claude/connector-traceroute` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26 (on-demand troubleshooting from the connector box). Ping and packet capture existed already.
- Feature — Troubleshooting › Ping and traceroute (it was Ping test) also traces the way from a site's connector to a device: every router in between, how fast each one answers, and where the way ends.
- How — `ping_probe.trace` sends echo requests with a growing TTL over the ping socket and reads the routers' ICMP errors from its error queue; no new right, program or package. A job is an address and `trace: true`; server and connector both check the address against the site's networks. Administrators only, in the audit log.
- API and data — `POST /pings`: `kind` (`ping`, `trace`). `GET /pings`: `kind`, and for a traceroute `hops` and `ending`. The connector's `ping` message has `trace: true`; one without it is never given a traceroute.
- Migrations: 155 (`ping_tests.trace`).
- Checks — Whole suite on SQLite, no failures (40 skipped). The connector tests of `test_pings.py` on PostgreSQL. Real probes across three routers in Linux network namespaces, unprivileged and with the raw socket: reached, prohibited, silent, no route. The page in Chromium at 1280 and 390 pixels with sample data. Not run: a connector in Docker, Windows, a real site.
- Watch — `claude/…` threads for the connector box, its reliability and site scans edit the connector too; agreed that none touches `ping_probe.py`, `pings.py` or the `ping` key. The menu thread may move the page: its id stays `ping`. No signed file changed (`outer_build.py check`).
- Next — Merge when Sam agrees. Run it once from a real connector in Docker and on Windows.

## 2026-12-26 · Claude · Exposure scan of a site's public address and network

- Branch `claude/site-scanning` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Feature — Security › Exposure scan shows what a site has open to the internet. The Stratum server, or a connector at another site, looks at the site's public address from outside.
- Feature — The same page scans the site's subnets from its connector: which devices are there, what is open on them, and what is weak about it, each with what to do. Versions are compared with published vulnerabilities.
- Feature — Devices that were not there in earlier scans are listed as new, with an alert if you want one. Phones that make up a new hardware address raise none.
- Feature — Scans can repeat every day, week or 30 days, and two alert rules tell about a serious finding and about a new device.
- How — `site_scan_probe.py` is plain Python, runs in the connector's own thread at a low priority, never signs in and stores nothing at the site. It reaches installed connectors as `connector_release.ADDED`. `site_scans.py` allows only a public address the site was seen with in the last three hours and that an administrator confirmed, and only the site's management networks. The connector checks those once more. `site_scan_findings.py` judges results when they are shown.
- API and data — `GET /site-scans`, `/site-scans/results`, `/site-scans/summary`; `POST /site-scans`, `/site-scans/{id}/stop`, `/site-scans/plan`, `/site-scans/accept`, `/site-scans/devices`. Exchange key `site_scan`. Alert kinds `exposure` and `newcomer`. For other modules: `site_scans.incident_events`, `site_scans.alerted`; it uses `lan_switches.listed` and `decoys.open_ports` when they are installed.
- Migrations: 150 (`site_scans`, `site_scan_hosts`, `site_scan_devices`, `site_scan_owned`, `site_scan_plans`, `site_scan_accepted`).
- Checks — Whole suite on SQLite: 3,401 passed, 40 skipped. `test_site_scans.py`, `test_connectors.py`, the alert, mobile app and connector update tests and `test_app.py` on PostgreSQL. One scan over a real connector link on loopback. The page in Chrome at 1440 and 390 pixels with simulated data. No signed file changed (`outer_build.py check`). Not run: a real site, a real public address, a Windows connector, a real NVD answer.
- Watch — A firewall may block the address a public scan comes from. When that is also the address of the Stratum server that a connector talks to, the site's link drops; the page warns about it. `connector_release.ADDED` must keep every name when branches are merged.
- Next — Merge when Sam agrees. Try it at a real site with its printers and phones.

## 2026-12-26 · Claude · Incidents and alert acknowledgements per site

- Branch `claude/incidents` · base `891bade` · tip is the commit adding this entry. Log entry only, no code.
- Migrations: none.
- Checks — `release_notes.py --check`. No tests were run, no code changed.
- Watch — `claude/keep-clients-apart` stores `alert_acks.ref` through `alert_channels.spot(site, ref)`. `incidents.py` writes `incident/<id>` there directly, so whichever of the two merges second adds `incident` to `alert_channels.UNIQUE`. Without it, an incident acknowledged in the console is not acknowledged in the phone app.

## 2026-12-26 · Claude · Incidents: related alarms as one

- Branch `claude/incidents` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Feature — Overview › Incidents puts alarms that belong together into one incident per site: outages, devices and links that are down, detections, threat list matches and bursts of blocked connections, in the order they happened.
- Feature — Every event in an incident says why it is there: the same client, the same device, an outage at the same site, or only close in time. "Not related" takes an event out.
- Feature — An incident can be acknowledged, resolved and given notes, and keeps its history. An incident of outages alone closes by itself 30 minutes after everything recovered.
- Feature — A new alert rule sends one alert per incident instead of one per alarm, by email and to the phone. It is off until it is added to a site.
- How — `incidents.worker` runs in `poll.py` every minute, reads what other modules already stored (`SOURCES`) and copies it into its own tables. `_link` decides the tie, strongest first, and it is stored with the event. Modules in `HOOKS` (`dns_lookups`, `threat_feeds`, `site_scans`, `decoys`) bring their own findings through `incident_events(c, tenant, since, until)` once they are merged. See `docs/incidents.md`.
- API and data — `GET /incidents`, `/incidents/summary`, `/incidents/{uid}`; `POST /incidents/{uid}/status`, `/notes`, `/separate`. All for administrators. Alert rule kind `incident`; history kind `incidents`.
- Migrations: 151 (`incidents`, `incident_events`, `incident_log`, `incident_turns`).
- Checks — Whole suite on SQLite: 3,375 passed, 40 skipped, before small later edits to types, spacing and tests; `test_incidents.py`, `test_app.py` and `test_deploy.py` again after them. `test_incidents.py` on PostgreSQL 16. The page in Chrome at 1376 and 390 pixels with made-up events. In a throwaway merge with `claude/dns-lookups` and `claude/threat-intel-all`, a DNS finding joined an incident and the threat list reader ran without a match. Not run with a real site, a real phone or `site_scans` and `decoys`.
- Watch — `threat_feeds` is read by `incidents._threats` only until it has `incident_events`. The other alert rules keep sending next to the new one. `claude/simplify-menu` moves the menu, so the button in `index.html` will conflict.
- Next — Merge when Sam agrees. Look at the first days of a real site: whether 10 and 30 minutes are the right times, and whether 200 blocked connections is the right limit.

## 2026-12-26 · Claude · The Windows install check matches the product again

- Branch `claude/windows-install-check` · base `f04b45d` (main) · tip is the commit adding this entry. Only checks changed: no product file, no signed file (`outer_build.py check`).
- How — Run 51964669583 of the Windows connector workflow failed in both jobs on outdated expectations. `upgrade`: connector 0.1.0 has an API 1 launcher, so it takes `version(1)`; the check wanted `version(2)` (since `88acf93`). It now wants the launcher's own release before the upgrade, and `version(2)` after it. `verify`: the agent's fixture pairing has a wrong certificate fingerprint and the connector beside it answers on TCP 6516, so the status is `agent-certificate` since `aafaa6f`, not `agent-waiting`. A failure before the upgrade now uninstalls the release that is installed.
- How — `tests/connector_install.py` on Linux failed too: a connector keeps its own listener certificate in `state/syslog-tls`. The check now allows that and nothing else.
- API and data — none. Migrations: none.
- Checks — `tests/connector_install.py` on Linux passes. With the real code of 0.1.0 (`c88a5c2`) against today's hub on loopback: it confirmed `version(1)`, and today's launcher on the same state confirmed `version(2)` 4 seconds after its start; the fixture pairing gave `certificate`. Not run: the workflow on Windows, so the steps after the two failures are still unproven there.
- Next — Run the workflow once on the release candidate, with Sam's approval. It is switched off on GitHub.

## 2026-12-26 · Claude · One signed install for the box branches

- Branch `claude/connector-signed-release` · base `claude/connector-box-setup`, with `claude/box-rogue-detection`, `claude/switch-mirror` and `claude/stratum-sensors` merged in · tip is the commit adding this entry. The reliability and decoy branches follow.
- Fix — Messages of the installer, the service and the Windows app say Stratum Sensor too.
- How — `rename_connectors.py` now also writes the name into shell scripts and into what runs at a site. The names inside the Windows installer stay: Windows finds an install to update by them. `connector_runtime.EXTRA` lists `sealed`, `site_box` and `lan_watch`; `connector_release.ADDED` is empty again.
- Migrations: none of its own (152 and 157 come with the branches).
- Checks — see the next entry of this branch.
- Next — Merge the last two branches, raise the versions in `outer_version.py` and `outer_linux.py`, run every check, then Sam builds and signs once.

## 2026-12-26 · Claude · Connectors keep logs during an outage and show their system status

- Branch `claude/connector-reliability` · on top of `claude/connector-box-setup` (it needs `sealed.py`) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Feature — When a site's internet drops, its connector keeps the logs on its own disk and sends them after it reconnects, with the time they arrived. Up to 10 GB or 14 days, and it never fills the disk.
- Feature — Kept logs are encrypted so that only the Stratum server can read them. Nothing readable, and no password, is stored on the connector.
- Feature — Click a connector in Overview › Connectors to see its system status: processor, memory, disk, running time, the last 24 hours, its version, and whether each of its jobs runs and receives anything.
- Feature — A nearly full disk, little free memory, a busy processor, a wrong clock, deleted logs or an update that went back now show on the connector and send an alert.
- Feature — A connector update is only accepted when the connector still receives everything it did before. Otherwise the previous version returns by itself.
- Fix — When a connector's memory was full, messages that had not been sent yet could be dropped as if they had arrived.
- How — `log_spool.py` (box) seals chunks of up to 2,000 messages; `Keeper` writes after 20 s without an answer. `connector_health.accept_spooled` stores each chunk once (`connector_spooled`). `site_receiver.Intake.flight` marks what is under way. `box_health.py` reads /proc. `connector.lost_listeners` blocks the confirmation of an update.
- API and data — `GET /connectors/{id}/health` (organization administrators); `health` per connector in `GET /connectors/overview`. Exchange: `box` and `spool` from the site, `spooled` back. Event 1624. Address key `box` on the Connectors page.
- Migrations: 153 (`connector_health`, `connector_health_history`, `connector_spooled`).
- Checks — Whole suite on SQLite, on top of the setup branch's 697044c: 3,434 passed, 42 skipped, 5 failed. Three of those say that the signed installs changed and pass once Sam signs; `test_app.py::test_relative_assets` and `test_internet.py::test_settings_reach_the_connector_and_are_guarded` come from the setup branch and are reported there. `test_connector_reliability.py` (32) on PostgreSQL too: a real hub and connector over loopback with an outage and a restart in between, SIGTERM to a real process, and a search of everything on the connector's disk. The page in Chrome against a running server at 1360 and 390 pixels. Not run on a real mini PC, not with a real outage.
- Watch — `connector_runtime.py` and `events.py` changed, so they belong in the next signed install (outage or bad update, crash loop, restart during a trial). `outer_build.py` was not run and no version bumped: the setup branch signs once for all. Everything else arrives as a normal code update. Flow, decrypted and RADIUS accounting queues are still in memory only. Old messages (kept or not) open no issues except a changed configuration.
- Next — Try it on the real mini PC: pull the network cable for an hour, then the power. Merge when Sam agrees.

## 2026-12-26 · Claude · A mini PC as the on-site box, and no credentials at a site

- Branch `claude/connector-box-setup` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Feature — A mini PC with Ubuntu Server becomes a site's connector without anyone configuring it on site. It installs itself from a USB kit, shows a claim code, and joins the site where you enter that code.
- Feature — The box encrypts its disk with a key held by its security chip, has no accounts and no remote login, and starts again by itself after a power cut. Its disk recovery key is sealed to your server and shown on request.
- Feature — Tamper alerts for on-site boxes: USB devices, sign-ins, changed files, new disk keys, Secure Boot or the firewall turned off, power loss, a moved box and an opened case where the hardware has a switch.
- Feature — The connectors dialog lists what is still a credential at a site, and which devices use SNMPv2c, which sends its community readable.
- Fix — No switch password can be kept at a site any more. Remote ChangeGuard, which used an account typed into a file there, is gone. Use Apply to switch or Configure, which sign in from the server.
- Fix — A connector refuses a proxy address that contains a password.
- How — Claim: `connector_enroll.claim` proves the key made in the TPM with a CSR, `connector_hub.grant` answers `waiting` until `connectors.claim` has the code (SHA-256 of the public key, 80 bits). `box_guard.py` writes `updater/box.json`, `site_box.py` sends it over the signed channel, `box_security.accept_from_site` keeps it. `sealed.py` seals with X25519 and AES-GCM to a key in `config["seal"]`.
- API and data — `POST /connectors` takes `claim`. New: `GET /connectors/box`, `GET /connectors/box-kit`, `POST /connectors/{uid}/box/acknowledge`, `POST /connectors/{uid}/box/recovery`. Alert kind `box`.
- Migrations: 152 (`site_connectors.claim_code`, tables `box_status` and `box_events`).
- Checks — `test_box.py` with a software TPM and a real loopback hub, and the connector, alert, install and deployment tests on SQLite. `test_box.py`, `test_sealed.py` and `test_connectors.py` on PostgreSQL too, and the whole suite on SQLite. A real Ubuntu 26.04 install in a virtual machine with Secure Boot and a software TPM: encrypted disk, first start without a passphrase, the key bound to PCR 7 afterwards, GRUB locked, no sign-in at the screen, nothing listening on the network. Not run: Docker and joining the server from that virtual machine, real hardware.
- Watch — `connector_enroll.py`, `install-site.sh`, `box-setup.sh`, `box_guard.py` and `site_install.py` belong to signed installs. `test_the_shipped_install_is_signed_and_current` fails until Sam signs all three (Docker, native, Windows MSI).
- Next — Finish the virtual machine test, combine the other box branches, bump the outer versions once, ask Sam to sign.

## 2026-12-26 · Claude · Rogue detection from the connector's own network port

- Branch `claude/box-rogue-detection` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Feature — A connector on Linux finds a second DHCP server and a false gateway on its own network port. No switch has to send syslog.
- Feature — Stratum warns about an unknown switch: one the connector hears, a neighbor of a managed switch, or several clients on one access port. Switches that were there before are listed without an alert.
- Feature — Security › DHCP and ARP names the VLANs that the connector does not hear, and how to add them.
- How — `packet_probe.lan` opens raw sockets with a kernel filter (ARP, DHCP, LLDP, CDP, STP) and can send a DHCP DISCOVER or an ARP question, nothing else. `lan_watch.py` reads the frames in the connector. `lan_box.py` takes the report, feeds `lan_threats.Table` and works out the VLANs. `lan_switches.py` runs in `ipam.work`. `lan_switches.listed` and `site_scans.alerted` keep one switch from raising two alerts.
- API and data — `GET /lan-threats` gains `switches`, `boxes`, `vlans`, `quiet`, `offers` per server; new `POST /lan-threats/switches/{id}` and `/lan-threats/box`. Connector exchange: `watch` both ways.
- Migrations: 157 (`lan_watch`, `lan_watch_sites`, `lan_switches`, `lan_switch_sources`).
- Checks — Whole suite on SQLite: 3,387 passed, 40 skipped, 2 failed; both looked at which file brings `lan_watch.py`, were corrected and pass. `test_lan_watch.py`, `test_lan_threats.py` and `test_ipam.py` on PostgreSQL too. Real raw sockets over a virtual cable with made-up frames, directly and through the capture service. The page in Chromium at 1440 and 390 pixels. Not run on a real network, with a real rogue server or with a real switch.
- Watch — A Docker connector needs an image with this `packet_probe.py`; until then the page says that its capture service is too old. `connector_release.ADDED` brings `lan_watch.py`; `Dockerfile.connector` and `connector_runtime.EXTRA` are signed files, so they and `site_install.BUNDLE` and `package_connector.py` were left to the combined install. No signed file changed (`outer_build.py check`).
- Next — Merge when Sam agrees. Try it on a real network.

## 2026-12-26 · Claude · Copy the firewall's switch port to the connector

- Branch `claude/switch-mirror` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Feature — Security › Intrusion detection sets up a port mirror (SPAN) on the switch, so that a spare network card of the connector's computer gets everything that goes to and from the firewall. It works with any firewall, also one that Stratum cannot read. Encrypted traffic stays encrypted.
- Feature — Stratum sets the mirror on Cisco Catalyst, Nexus and Business, Arista, Aruba CX, ArubaOS-Switch, Juniper, FortiSwitch behind a FortiGate and UniFi switches, with a review, approval and read-back. For Dell OS10, SONiC, Meraki and others it shows the exact steps.
- Feature — The review refuses a port that another device needs, and warns when the port is too slow for the firewall's or when a mirror that is in use would be replaced.
- Feature — Intrusion detection names the network card that the copy arrives on, and says when a cable is in the wrong port or the card is nearly full.
- How — Topic `mirrors` of `switch_config.py` with `drivers.mirror_state`, `mirror_lines` and `mirror_back`; `_FortiMirrors` and `unifi_config.Mirrors` for switches behind a controller. `port_mirror.judge` is the review, `overview` finds the ports (LLDP or CDP names, else the place of the site's gateway). `packet_probe.COPIED` notes per card when a packet for somebody else came.
- API and data — `GET /port-mirrors?site=`. `GET /intrusion`: `copy.cards` and `copy.notes`. The connector's `capture_sources` cards have `speed`, `mac` and `copy`. `switch-config` state has `mirrors`, and FortiSwitch and UniFi switches answer to it with that one topic.
- Migrations: none. No signed file changed (`outer_build.py check`).
- Checks — Whole suite on SQLite: 3,422 passed, 40 skipped. `test_port_mirror.py` sets, changes, refuses and removes a mirror on a simulated switch of each platform. The dialog in a browser at 1280 and 390 pixels against a simulated Catalyst. Not run on a real switch.
- Watch — The removal of a session on Cisco Business is not confirmed in its manual. A connector from before this release refuses the change, and does not say which card gets the copy. The port that gets the copy is only safe to choose as far as the last poll knows; UniFi checks its uplink again before writing.
- Next — Merge when Sam agrees. Try one real switch per platform.

## 2026-12-26 · Claude · Site connectors are called Stratum Sensors, with a logo

- Branch `claude/stratum-sensors` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Feature — Site connectors are now called Stratum Sensors in the menu, pages, messages and guides. Installed ones keep working and need nothing.
- Feature — Stratum Sensors have a logo of their own: a brain that is half circuit board. It takes the color of the theme.
- How — `rename_connectors.py` rewrites texts and nothing else; `NAME` is the one place for the name. Files, services, images, routes, tables, settings and log event names keep "connector", and so does every file that runs at a site or is signed for it (`shipped()`). `shownName` in `app.js` shows the name for stored audit actions and system log messages.
- API and data — None. The labels in some API answers changed, no keys.
- Migrations: none. No signed file changed (`outer_build.py check`).
- Checks — Whole suite on SQLite: 3,356 passed, 40 skipped, 6 failed. Five of the six quoted the old wording or found a text that was missed; the sixth found a wrong rewrite in `poll.py` that is now undone. Those files, `test_deploy.py` and `test_app.py` pass after the fix (187); the whole suite was not run again. Browser checks `tenancy`, `dhcp_agents`, `switch_face`, `wireless_config`, `local_ai` and `safe_undo` pass. `browser.cjs` stops at `#console-key`, and does so on main too. Pages looked at in five themes and at 390 pixels, the logo in all 19. PostgreSQL not run.
- Watch — When merging: on a conflict take the other side's text and run `python rename_connectors.py`, then the tests. The Windows app is still named Stratum Site Connector, and the installers and the texts of `drivers.py`, `events.py` and `dhcp_role.py` still say connector: those change with the next signed install. The audit log's search looks in the stored words, so there it is "connector".
- Next — Merge with the combined release. Put `sensorLogo()` in the header of the page from `claude/connector-reliability` (`.sensor-name` in `sensor.js`).

## 2026-12-26 · Claude · Install changes for the decoys, to be signed

- Branch `claude/decoy-services-box` · base `claude/decoy-services` · tip is the commit adding this entry. For the box setup branch to take over, so that Sam signs once.
- How — `STRATUM_DECOYS=1` (kept as `DECOYS` in `.env`) allows the two programs of `decoy.py`: services `door` and `decoy` in Docker (profile `decoy`), units `stratum-site-door` and `stratum-site-decoy` as a Linux service. The host firewall opens TCP 23, 80 and 445 to private addresses. `outer_build` watches `decoy.py`, because these two run from the install and not from a release.
- Migrations: none.
- Checks — Site install, host firewall, deployment and connector update tests pass. Two tests of `test_outer_build.py` fail on purpose: the Docker and Linux installs changed and are not signed again. The services themselves ran in Docker and on Ubuntu 24.04 in containers; `install-site.sh` from start to end and the real image were not run.
- Watch — Versions in `outer_version.py` and `outer_linux.py`, both packages and the signatures are not changed here.
- Next — Combine with the box setup, raise the versions, build and let Sam sign.

## 2026-12-26 · Claude · Decoy services that catch somebody looking around

- Branch `claude/decoy-services` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Feature — Security › Decoys: the site connector's computer can pretend to be a file share, an old sign-in page and Telnet. Nobody has a reason to use them, so any connection shows that somebody looks around in the network. The page names the device, what it did and what to do, and it can raise an alert.
- Feature — A password typed into a decoy is never stored, logged or sent. Decoys run apart from the connector and its data, and answer private addresses only, never the internet.
- Feature — Stratum's own network scans do not set decoys off, and an administrator can approve other scanners.
- How — `decoy.py` runs as two programs beside the connector: `door` has the network and passes bytes on unread, `play` answers and has no network, rights or files. `Link` in `connector.py` asks the door every 2 seconds and sends contacts to the server in batches with an id. `decoys.py` matches approved scanners when it reads, so approving one also settles the past.
- API and data — `GET /decoys`, `GET /decoys/summary`, `POST /decoys/settings`, `/decoys/handled`, `/decoys/scanners`, `/decoys/scanners/{uid}/delete`; administrators only. Alert kind `decoy`. The connector's site settings and report have `decoys`. `decoys.incident_events` for incidents, `decoys.open_ports` for subnet scans. `decoy.py` reaches connectors in a normal update (`connector_release.ADDED`).
- Migrations: 156 (`decoy_sites`, `decoy_status`, `decoy_hits`, `decoy_scanners`).
- Checks — Whole suite on SQLite: 3,374 passed, 40 skipped. `test_decoys.py` on PostgreSQL too. impacket and smbprotocol, curl and Telnet against the running decoys. The two programs in Docker and as systemd services on Ubuntu 24.04 in containers: a visitor is reported, the password is in no log or file, and `play` reaches no network, key or connector file. The page in a browser at 1280 and 390 pixels. Not run: the real connector image, `install-site.sh` from start to end, a real site.
- Watch — No signed file changed here. A site can run decoys only after the connector install has the `door` and `decoy` services: the tested changes are on `claude/decoy-services-box` for the box setup branch, so that Sam signs once. Until then the page shows a line to run that an older install does not know. Do not merge this before that install is signed.
- Next — One run at a real site, and Windows' own file browser against the file share.

## 2026-12-26 · Claude · Organizations and sites checked for separation

- Branch `claude/keep-clients-apart` · base `f04b45d` (main, 2026.12.26.3) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Fix — An administrator of one site no longer sees the nickname or host name that another site of the same organization gave to the same laptop, on the pages and the export of Authentication, and cannot find a client by such a name.
- Fix — The warning that one person is signed in at two sites no longer names the other site to people who have no access to it.
- Fix — A site administrator can no longer learn that a detection rule matched at another site, and Change impact no longer names a synthetic check that runs only at other sites.
- Fix — When two sites use the same private addresses, reading the firewall rules or cables of one no longer puts off the reading of the other. A kept sign-in to a UniFi controller is no longer shared between them either.
- Fix — An alert about the same address, detection or check at two sites is now two alerts in the phone app. Acknowledging or ending it at one site no longer hides it at the other, and PagerDuty keeps one incident per site.
- How — `radius_auth._client_names` takes the user and reads the site in view. `drivers.here(address)` adds the site of the job (`Place.site`, the id of the connector) to what the server remembers about a device. The alert text of "two sites" says "at another site"; the page adds the name for those who may see it.
- How — `alert_channels.spot(site, ref)` names an alert across sites: the ref alone for the kinds in `UNIQUE`, whose ref holds an id of one site, and `site/ref` for all others. Acknowledgements, the tag of a phone's notification and PagerDuty's `dedup_key` use it.
- API and data — `POST /mobile/acknowledge` takes an optional `site`. The signed webhook is unchanged. `drivers.Place` has `site`.
- Watch — An acknowledgement of an open address, detection, sign-in, synthetic or capacity alert has to be given again after the update, and a PagerDuty incident about one that is open during the update has to be resolved by hand.
- Watch — A client marked as expected (Security › Suspicious clients) at one site is still marked at the others. `claude/security-overhaul` fixes that for new marks.
- Migrations: none. No signed file changed (`outer_build.py check`).
- Checks — `test_site_isolation.py` (new, 7 tests, each fails on the released code) on SQLite and PostgreSQL. Whole suite on SQLite: 3,365 passed, 40 skipped. On PostgreSQL also `test_radius_journal.py`, `test_tenant_isolation.py` and `test_impact_scope.py`. Not tried with real connectors or devices.
- Watch — Organization-wide by design, and readable by site administrators: the firmware library, names of automation destinations, own detection rules, who set the approval policy and the AI server. Two sites of one organization cannot both enrol the same address (`UNIQUE(collector,address)`). Any new cache in the server must use `drivers.here(address)`, never an address alone. `GET /devices/{uid}/access` answers 500 for a Meraki network (`ipaddress` gets the API address); not changed here.
- Next — Merge when Sam agrees. Extend `test_site_isolation.py` with a marked row for each new table that holds client data.

## 2026-12-26 · Claude · Intrusion detection without decrypted traffic

- Branch `claude/intrusion-any-traffic` · base `880628e` (main) · tip is the commit adding this entry. Asked for by Sam on 2026-12-26.
- Feature — Intrusion detection no longer needs decrypted traffic. It starts by itself at a site when a firewall sends its logs there, and warns when a client asks for or connects to one of about 41,000 known bad sites and addresses.
- Feature — Intrusion detection also reads any copy of the traffic that a port mirror sends to a connector, on any network card and encrypted as it is. Mirrors over the network (ERSPAN, GRE, VXLAN) work too. The engine on the connector's computer is needed for this.
- Feature — Security › Intrusion detection shows whether anything arrives and is checked: the last log line and packet, the last hour, and the last 24 hours, per site. "Working, nothing found" and "nothing arrives" now look different.
- Feature — The detection rules are downloaded when the server first starts, without a setting. Rules for encrypted connections, DNS and known bad addresses are used as well, 48,000 in all.
- Feature — A test page that needs no decryption: open stratum-detection-test.example.com behind the firewall, and the page says that detection works.
- Fix — A DNS question for a bad site no longer recommends quarantine, because the client is often the site's DNS server.
- How — `intrusion_logs.Index` takes rules apart that look for one name or address and nothing else. `firewall_logs.ingest` collects names (`_visited` also reads web filter lines that let a visit pass) and calls `intrusion.logs`. `packet_probe.ALL` ("*") reads every card through a BPF filter that leaves out the computer's own traffic. `decrypted.attach` gives such a reader to a connector that reported `wide`. A card chosen in Decrypted traffic goes first.
- API and data — `GET /intrusion`: per site `logs`, `copy`, `activity`, `auto`; `command` moved into `copy`; state `needs` is gone, `setup` is new. `POST /intrusion/settings`: `mirror`. The connector's `capture_sources` has `wide`, its engine status has `packets`, `amount`, `flows`, `web`, `tls`, `names`.
- Migrations: 146 (`decrypted_sites.sites_too`, `intrusion_sites.mirror`, `lines_at`, `names_at`, table `intrusion_activity`).
- Checks — Whole suite on SQLite: 3,358 passed, 40 skipped. `test_intrusion_logs.py`, `test_intrusion.py` and `test_decrypted.py` on PostgreSQL too. Suricata 8.0.9 as shipped with 48,038 rules: 24 of 24 bad names found in 412 encrypted connections and 413 DNS questions, some inside GRE, ERSPAN and VXLAN, and no ordinary site reported. The page in a browser at 1280 and 390 pixels. Not run with a real firewall.
- Watch — Reading the rules takes a server about 4 seconds of one processor at its start and after each update. `intrusion_sites` rows made by the server have the actor `Stratum`; an alert about silence needs something to have arrived once, or a person who turned it on. Old connectors do not report `wide` and are not told "*". No signed file changed (`outer_build.py check`).
- Next — Merge when Sam agrees. Try it with a real firewall. TLS fingerprints and file hashes from the engine, once `claude/threat-intel-all` has lists for them.

## 2026-12-26 · Claude · An upgrade no longer fails on a device without a sign-in

- Branch `claude/upgrade-key-check` · base `38a1221` (main, 2026.12.26.1) · tip is the commit adding this entry.
- Fix — An upgrade no longer stops and rolls back because the first device in the database is a UniFi, FortiGate or Meraki member. Such a device has no sign-in of its own, and the check of the encryption key tried to read it.
- Fix — When the health check of an upgrade fails, it says which part failed.
- How — `update_check.verify` took `SELECT secret FROM devices LIMIT 1`, and members store `-`. The checks of backups in `system_backup.py` had the same fault. `stratumctl health` prints the one JSON line of `update_check.py`, which holds no secrets.
- Migrations: none. No signed file changed (`outer_build.py check`).
- Checks — New test in `test_updater.py` on SQLite and PostgreSQL. The updater, deployment, backup and outer install tests on SQLite. The whole suite was not run again.
- Watch — Any other code that tests the key with a stored device sign-in must skip `-`.

## 2026-12-26 · Claude · Combined release of the work finished on 2026-12-25

- Branch `claude/combined-1226` · base `bbd1023` (main, 2026.12.25.5) · tip is the commit adding this entry. Sam asked for it on main on 2026-12-26.
- Holds `claude/unifi-no-open-port`, `claude/noc-unifi`, `claude/unifi-nearby-networks`, `claude/capacity-unifi`, `claude/mark-devices-offline`, `claude/intrusion-preset`, `claude/dhcp-dns-autotrust` (PR 62), `claude/mobile-app-security` and the one-site pages (never pushed as a branch). Their own entries are below.
- Feature — Security › DHCP and ARP lists and trusts a Windows DHCP server by itself when the DHCP/DNS agent on it finds the DHCP role. A new list shows DNS servers the same way.
- Feature — Stratum also warns when another device answers for the address of a DNS server.
- Feature — Intrusion detection uses the processors and memory of a bigger connector computer by itself. With 4 cores and 8 GB it keeps up with about 2 Gbit/s of decrypted traffic.
- Feature — The page says Overloaded also when the engine's memory is full, says what the computer needs, and shows the line to run.
- Feature — The preset Everything also shows 1,334 rules that give hints for a hunt. Recommended and Only clear threats do not change.
- Feature — Intrusion detection comes with a ready-made preset, Recommended, that needs no tuning. Two others show only clear threats, or everything. A preset is chosen per site and works at once, also for what was found before.
- Feature — Intrusion detection says in plain words what a client did, how serious it is and what to do, step by step. One entry covers all rules that matched for the same problem, and the rules are under Technical details.
- Feature — A finding can be marked as handled, and comes back when it happens again. What is normal at a site can be hidden there.
- Feature — Alerts of intrusion detection use the same words and name the first step. Turning detection on can also turn its alerts on, the way the site sends its other ones.
- Feature — Mark offline on a device page makes Stratum ignore a device that is off on purpose: no polls, no issues, no alerts, and it is not in the health counts. It stays listed with its history until you choose Back in use.
- Feature — Capacity covers UniFi: uplinks and internet ports, the PoE budget of switches, and the DHCP ranges a UniFi gateway serves. Uplink traffic recorded before this release counts.
- Feature — Capacity shows how full things are soon after the first poll, instead of staying empty until a full day has passed.
- Feature — Wireless › Nearby networks works for UniFi sites: every network the access points hear, with channel, signal, security and the access point that hears it best. It works for a console on site, a hosted controller and Ubiquiti's cloud.
- Feature — Wireless › Overview, RF and channels, and Events also show UniFi access points: radios, channel use, transmit power, clients per band, and changes between polls. What UniFi does not report is left out or named, never shown as zero.
- Feature — A switch or gateway that you remove from UniFi is released from Stratum by itself, about ten minutes later. Its history is kept under Offboarded switches, and it is added again when UniFi adopts it again.
- Feature — The page of a UniFi switch shows its uplink and the uplink's traffic, clients, CPU and memory, and the clients whose port UniFi does not name. It says what UniFi leaves out per port, and what helps.
- Feature — A UniFi controller hosted by another company needs no port open to the internet. Through Ubiquiti's cloud, with an API key from unifi.ui.com, Stratum now reads the same detail as a sign-in at the controller: each client's switch port and VLAN, port names and traffic, neighbors with both ports, and serial numbers.
- Feature — The sign-in step for a controller at its own address says that the Stratum server must reach that address, and offers Ubiquiti's cloud in one click for a controller that has to stay closed.
- Fix — Overview > Connectors shows the connectors of the selected site only. Before, it listed those of every site.
- Fix — Synthetic monitoring shows the checks and results of the selected site only. A new check suggests that site.
- Fix — Sites is no longer in the menu. The list of every site, where sites are edited and removed, opens with All sites in the site selector.
- Fix — "What Stratum can see" no longer says that no device sends syslog when a firewall does. It counts switches there, and firewalls under Traffic records.
- Fix — A DHCP/DNS agent on the same computer as the site connector is now known by the connector's address. Before, it could have none.
- Fix — Intrusion detection looks deeper into web pages and uploads over HTTP/1. Before, only the first 4 KB of each was compared with most rules. Now it is the first 1 MB, and 10 MB on a bigger computer.
- Fix — The close button of a device page stays in the corner when the buttons need a second line.
- Fix — Capacity names the UniFi consoles that refuse the detailed read, and says what is missing there.
- Fix — A wireless report that a controller stopped sending is marked as not current, even while the controller still answers its polls.
- Fix — A UniFi switch keeps its device and history in Stratum when the way its controller is read changes. Before, it could be added a second time.
- Fix — The NOC dashboard shows the uplink traffic of a UniFi switch that reports no traffic per port, and no longer points to IOS XE.
- Fix — UniFi switches have no command line, so Stratum no longer offers a terminal, a console or commands for them.
- Fix — A UniFi switch that is offline when it is added, or that its controller no longer reports, is now an active issue.
- Fix — While a UniFi console cannot be read, its switches no longer count as up.
- Fix — Ports without a link no longer make the total on the NOC dashboard look incomplete.
- Fix — A UniFi switch page no longer shows link and speed only because the reads ran out of time: the list with port names, VLANs, traffic, neighbors and learned addresses is read first, on its own. The result says whether the console answered it.
- Fix — UniFi switches, gateways and access points show a serial number with every way of signing in.
- Fix — Changing a password, logging out other sessions, turning on two-step sign-in, and disabling or signing out an account now also stop the alerts on that account's phones. Before, a phone added with a stolen session kept getting alerts. Turn alerts on again in the phone app afterwards.
- Fix — When somebody else signs in on a phone, it no longer gets the alerts of the account before.
- Fix — Signing out of the phone app works when alerts were already removed elsewhere, and for an account that has no access left.
- Fix — Choosing which alerts a phone gets no longer moves it to the organization on the screen.
- Fix — At a site with a connector, a port change, bounce or quarantine that ran while the switch was being polled was reported as "The site connector is too old", although it went through. Its real result is shown now.
- How — Joined by hand: `unifi_members.sync` and `release`. A device marked offline that the console no longer lists keeps its status `ignored` and its last readings while the whole lists without it are counted, and is then released; when the console lists it again, the count starts over. Capacity leaves devices and consoles marked offline out.
- Migrations: 141, 142, 143 and 145. 144 is unused.
- Checks — `outer_build.py check`: the signed outer installs did not change, so no new signature. Two new tests in `test_offline.py` for a marked device that UniFi no longer has. Full suites on SQLite and PostgreSQL before main moved. Not run: real devices.

## 2026-12-25 · Claude · Connectors and synthetic monitoring show one site

- Branch `claude/one-site-pages` · base `9f2af1a` (main) · tip is the commit adding this entry.
- Fix — Overview > Connectors shows the connectors of the selected site only. Before, it listed those of every site.
- Fix — Synthetic monitoring shows the checks and results of the selected site only. A new check suggests that site.
- Fix — Sites is no longer in the menu. The list of every site, where sites are edited and removed, opens with All sites in the site selector.
- How — `connectors` and `synthetics` left `orgPages` in `app.js`, so they follow the site selector. `connectors.js` filters `GET /connectors/overview`; `GET /synthetics?site=` already did. The number next to Connectors counts the selected site, and every site on organization pages. The page `locations` is unchanged and old links open it.
- API and data — none. Migrations: none. No signed file changed.
- Checks — Full suite on SQLite: 3,239 passed, 40 skipped, and one error while a temporary folder was removed (`test_tunnel.py`), which passed when run again. `tests/tenancy.cjs` covers the three changes with two sites. `tests/browser.cjs` stops at `#console-key` (line 331), on unchanged main as well.
- Watch — **Run now** runs a check at every site it is set for, also those not shown. Installers and agents still say Sites > Connectors, because those files are signed.
- Next — sam approves for main.

## 2026-12-25 · Claude · DHCP and DNS servers with an agent are trusted by themselves

- Branch `claude/dhcp-dns-autotrust` · base `bbd1023` (main) · tip is the commit adding this entry. Not merged: sam wants one combined release.
- Feature — Security › DHCP and ARP lists and trusts a Windows DHCP server by itself when the DHCP/DNS agent on it finds the DHCP role. A new list shows DNS servers the same way.
- Feature — Stratum also warns when another device answers for the address of a DNS server.
- Fix — "What Stratum can see" no longer says that no device sends syslog when a firewall does. It counts switches there, and firewalls under Traffic records.
- Fix — A DHCP/DNS agent on the same computer as the site connector is now known by the connector's address. Before, it could have none.
- How — `lan_threats._agents` and `_with_agents` read `dhcp_servers` on every look, so trust ends with the role or the agent. `client_identity._roles` takes the role from the agent's report, for an older agent from its scopes and names. An answer heard on the network never sets a role. An agent on a server without the DHCP role no longer makes that server a known DHCP server.
- API and data — `GET /lan-threats` has `dns`, `servers[].agent`, and `coverage.firewalls` and `coverage.flows` in place of `traffic`. Agent reports have `roles` in their first part; an older hub ignores it.
- Migrations: **143** (141 and 142 are taken by parallel threads) `dhcp_servers.dhcp_role`, `dns_role`, filled for agents that already reported scopes or names.
- Checks — Full suite on SQLite: 3,264 passed, 40 skipped, none failed, with the migration still numbered 141. `test_lan_threats.py` and `test_client_identity.py` on PostgreSQL 16. Ruff, `node --check`, `outer_build.py check`. The page in Chromium with simulated data, wide and at 390 px. Not run: a real Windows server, an image build, `tests/browser.cjs`.
- Watch — `dhcp_role.py` changed, so agents update their code by themselves. The signed outer installs did not change. An older agent on a DNS server without A records in a primary zone is not listed until it updated.

## 2026-12-25 · Claude · Intrusion detection uses a bigger connector

- Branch `claude/intrusion-preset` · base `b105eb8` · tip is the commit adding this entry. No signature needed: nothing in `outer_build.inputs()` changed (`outer_build.py check`).
- Fix — Intrusion detection looks deeper into web pages and uploads over HTTP/1. Before, only the first 4 KB of each was compared with most rules. Now it is the first 1 MB, and 10 MB on a bigger computer.
- Feature — Intrusion detection uses the processors and memory of a bigger connector computer by itself. With 4 cores and 8 GB it keeps up with about 2 Gbit/s of decrypted traffic.
- Feature — The page says Overloaded also when the engine's memory is full, says what the computer needs, and shows the line to run.
- Feature — The preset Everything also shows 1,334 rules that give hints for a hunt. Recommended and Only clear threats do not change.
- How — `packet_probe.SIZES` has Suricata's memory limits and body limits by the memory of its container. `install-site.sh` sets `IDS_MEMORY` (2g, 4g from 7,000 MB, 8g from 15,000 MB) and writes the number to `updater/engine-memory`, which the connector hands to the capture helper. `roomy()` (4 processors, 7,000 MB) turns on `Ring` (packet_mmap, 128 MB) and `Apart` (the `Observer` in a process of its own). `_skipped` adds the engine's own losses from its statistics.
- API and data — `GET /intrusion` has `memory` per site. Migrations: none.
- Checks — Full suite on SQLite: 3,282 passed, 40 skipped, 1 failed and passed alone (`test_synthetics.py::test_sites_and_access` looks for "abc" in text with random ids). Real engine: load, depth, simulated attacks, and the shipped `capture` and `ids` containers. Not run: a real firewall, a real network card, `install-site.sh` with real Docker, arm64.
- Watch — A connector that already runs detection keeps 2 GB until somebody runs the install line again. The engine compares with one thread; more needs `--runmode autofp` in `compose.connector.yaml`, which needs a new signature.

## 2026-12-25 · Claude · Intrusion detection for administrators who do not know rules

- Branch `claude/intrusion-preset` · base `bbd1023` (main, 2026.12.25.5) · tip is the commit adding this entry. No signature needed: nothing in `outer_build.inputs()` changed (`outer_build.py check`).
- Feature — Intrusion detection comes with a ready-made preset, Recommended, that needs no tuning. Two others show only clear threats, or everything. A preset is chosen per site and works at once, also for what was found before.
- Feature — Intrusion detection says in plain words what a client did, how serious it is and what to do, step by step. One entry covers all rules that matched for the same problem, and the rules are under Technical details.
- Feature — A finding can be marked as handled, and comes back when it happens again. What is normal at a site can be hidden there.
- Feature — Alerts of intrusion detection use the same words and name the first step. Turning detection on can also turn its alerts on, the way the site sends its other ones.
- How — `intrusion_words.py` gives each rule a severity, a grade (the first preset that shows it) and a topic, from its name, class and confidence, and has the words of each topic. `intrusion.store` writes grade and topic with the match. The preset filters in SQL (`VIEWS`), so the engine and the connector are unchanged. Attack attempts from a public address are low and outside Recommended.
- API and data — `GET /intrusion/matches` answers `findings` in place of `rows`, and takes `view` (empty, `handled`, `all`). `POST /intrusion/settings` takes `preset` and `alert`. `POST /intrusion/ignored` takes `sids` in place of `sid`. New `POST /intrusion/handled`.
- Migrations: **141** (`intrusion_sites.preset`; `grade`, `topic`, `handled` on `intrusion_matches`).
- Checks — Full suite on SQLite: 3,275 passed, 40 skipped; one cleanup error of a temporary folder in `test_tunnel.py`, which passed when run again. `test_intrusion.py` also on PostgreSQL. 9,493 matches that Suricata made of simulated attacks went through the server with each preset (5,010, 735 and 9,039 findings). Chromium at 1280 and 390 px. Not run: a real firewall.
- Watch — Alert keys are now topic and client, so an alert that is open during the upgrade ends and is sent once more in the new words. Suspicious program names and shellcode patterns are medium now, not serious.
- Next — A real firewall. Then look at which topics are noisy there and move their families in `intrusion_words.SPECIAL`.

## 2026-12-25 · Claude · Mark a device as offline

- Branch `claude/mark-devices-offline` · base `bbd1023` (main) · tip is the commit adding this entry. Held for sam's combined release; no pull request yet.
- Feature — Mark offline on a device page makes Stratum ignore a device that is off on purpose: no polls, no issues, no alerts, and it is not in the health counts. It stays listed with its history until you choose Back in use.
- Fix — The close button of a device page stays in the corner when the buttons need a second line.
- How — `offline.py`, [docs/offline.md](docs/offline.md). `devices.offline_at` keeps it out of the claims and the judging queries; the stored sample gets `"status": "ignored"`, so code that reads only the last sample sees neither an answer nor a failure. In the browser, `inUse(d)`. A console, FortiGate or Meraki organization takes its members along. Back in use clears the sample, so what changed meanwhile raises no issue.
- API and data — `POST /devices/{id}/offline` `{"offline", "note"}` (administrators of the site; 409 while a change or software update runs). `/inventory` has `offline_at`, `offline_by`, `offline_note`. Read API: status `ignored` and a total for it. Migrations: 142 (three columns on `devices`).
- Checks — whole suite on SQLite (3,265 passed, 40 skipped); new `test_offline.py` also on PostgreSQL; ruff; Chromium at 1376 and 390 px with synthetic devices. `tests/browser.cjs` stops at line 331 (`#console-key`), and does so on main too. Not run here: the rest of the suite on PostgreSQL, real devices.
- Next — Marking several devices at once from the device list, if sam wants it.
- Watch — New code that counts, judges or alerts on devices must skip `offline_at IS NOT NULL`. Member syncs (`unifi_members.py`, `meraki.py`, `fortinet.py`) skip marked members right after the row lookup. When merging `claude/noc-unifi`: `rekey()` keeps running for marked members, and `release()` must write its identity without an `offline_at` filter and keep `"status": "ignored"`. CVE, firmware and lifecycle pages still list marked devices on purpose.

## 2026-12-25 · Claude · Capacity for UniFi

- Branch `claude/capacity-unifi` · base `8a51b33` (`claude/unifi-no-open-port`) · tip is the commit adding this entry. Not merged: waits for sam's combined release.
- Feature — Capacity covers UniFi: uplinks and internet ports, the PoE budget of switches, and the DHCP ranges a UniFi gateway serves. Uplink traffic recorded before this release counts.
- Feature — Capacity shows how full things are soon after the first poll, instead of staying empty until a full day has passed.
- Fix — Capacity names the UniFi consoles that refuse the detailed read, and says what is missing there.
- How — `UniFi.legacy_devices` takes the uplink port, `total_max_power` with `poe_power`, and the gateway's `network_table` from the `stat/device` answer it already had; no request is added. `unifi_members.measured` puts the ports of a gateway that is the console under the console, for history only. `capacity._unifi_uplink` falls back to the device's own uplink rate when the ports are refused.
- API and data — optional `ports[].uplink`, `devices[].poe`, `devices[].uplink_mbps` and `unifi.dhcp` in the UniFi sample (`remote_results`); `latest.poe`, `ports[].uplink` and `unifi_member.uplink_speed` on UniFi devices; history figures `dhcp/<range>`; `GET /capacity` gains `limited`, and `days` is 0 before the first full day.
- Migrations: 145 (`capacity_days` takes DHCP ranges of a device).
- Checks — new tests in `test_capacity.py`, the whole suite on SQLite, `ruff check .`, the page in Chromium at 1376 and 390 px on a simulated controller. Not run: PostgreSQL, a real UniFi console.
- Watch — `ports[].uplink` also makes the port guards (bounce, quarantine, suspicious clients) treat a UniFi uplink as one. `claude/noc-unifi` and `claude/unifi-nearby-networks` edit the same functions in `drivers.py`, `remote_results.py` and `unifi_members.py`; keep all of them when merging.
- Next — sam looks at Capacity for a real UniFi site: PoE watts and DHCP counts against UniFi's own page.

## 2026-12-25 · Claude · Nearby networks and radio data from UniFi

- Branch `claude/unifi-nearby-networks` · base `8a51b33` (`claude/unifi-no-open-port`) · tip is the commit adding this entry. Not merged: goes to main with the combined release sam asked for.
- Feature — Wireless › Nearby networks works for UniFi sites: every network the access points hear, with channel, signal, security and the access point that hears it best. It works for a console on site, a hosted controller and Ubiquiti's cloud.
- Feature — Wireless › Overview, RF and channels, and Events also show UniFi access points: radios, channel use, transmit power, clients per band, and changes between polls. What UniFi does not report is left out or named, never shown as zero.
- Fix — A wireless report that a controller stopped sending is marked as not current, even while the controller still answers its polls.
- How — One more legacy read per site, `stat/rogueap`: last in `unifi_hosted.Classic.reads`, and in `drivers.UniFi.read` after `stat/health` with its own 4 seconds, only when `stat/device` answered. `UniFi.insight` turns it and `stat/device` into `_rf`, the shape the Catalyst 9800 uses, so `poll.py`, `wireless.roll` and `remote_results.Insight` did not change. A missing list adds no reason and does not make a poll partial. `rogue_counts.flagged` counts `is_rogue`; `kind` is `rogue` or `neighbor`.
- API and data — `GET /wireless/insight` has `classic` per controller (UniFi: `full`, `refused`, `timeout`).
- Migrations: none.
- Checks — Whole suite on SQLite before the last wording changes in `wireless_view.js`: 3,244 passed, 40 skipped; `ruff check .`; the four pages in Chrome on desktop and phone width in the demo. Not run: PostgreSQL, a real UniFi controller, the real api.ui.com.
- Watch — `stat/rogueap` is not in Ubiquiti's published API. Field names are from unpoller and unifly. What makes UniFi set `is_rogue` is not documented either, so the page only says that UniFi marked it. Wi-Fi health now gets power, own airtime and cable speed of UniFi access points and can name them as causes. `claude/noc-unifi` also edits `UniFi.read`, `assemble` and `Classic.sample`.
- Next — Open Nearby networks for a real UniFi site after the release and compare it with UniFi Network.

## 2026-12-25 · Claude · Release a device that is removed from UniFi

- Branch `claude/noc-unifi` · on top of the entry below · tip is the commit adding this entry. Not merged: sam decides.
- Feature — A switch or gateway that you remove from UniFi is released from Stratum by itself, about ten minutes later. Its history is kept under Offboarded switches, and it is added again when UniFi adopts it again.
- Fix — A UniFi switch keeps its device and history in Stratum when the way its controller is read changes. Before, it could be added a second time.
- How — `unifi_members.release` needs `READS` whole lists in a row over `WAIT` seconds (`DOUBT`, a day, for an empty console or a missing UniFi site), counted in `latest.gone`, then `offboard.release` archives and purges with an audit entry. `unifi_members.rekey` follows a device by serial number: the classic reads and the Network API give one device different ids, and `drivers.UniFi.collect` may use either in any poll.
- API and data — `unifi.listed` (optional in `remote_results`): whether `unifi.devices` is every device of the console, by its own `totalCount`. Absent or false never releases. Migrations: none.
- Checks — Whole suite on SQLite: 3,268 passed, 40 skipped, one test that expected the old behaviour (updated, passes) and one temp-folder cleanup error in `test_radius_auth.py` (passes when run again). After joining `claude/unifi-no-open-port` (`8a51b33`): the UniFi and offboarding tests on SQLite and on PostgreSQL 16, and `ruff check .`. Not run: a real UniFi controller, the browser tests again.
- Watch — A site connector older than this release sends no `listed`, so nothing is released behind it until it is updated. A console removed from Site Manager is not released: Stratum only sees that it does not answer. `claude/mark-devices-offline` skips marked devices in `sync`: keep the `UPDATE` in `unifi_members.release` without its offline filter, and keep the status `ignored` in `latest` for them.
- Next — sam reviews; remove one spare device on a real console.

## 2026-12-25 · Claude · UniFi switches on the NOC dashboard and their own page

- Branch `claude/noc-unifi` · base `bbd1023` (main), joined with `claude/unifi-no-open-port` (`79bf18e`) · tip is the commit adding this entry. Not merged: sam decides.
- Feature — The page of a UniFi switch shows its uplink and the uplink's traffic, clients, CPU and memory, and the clients whose port UniFi does not name. It says what UniFi leaves out per port, and what helps.
- Fix — The NOC dashboard shows the uplink traffic of a UniFi switch that reports no traffic per port, and no longer points to IOS XE.
- Fix — UniFi switches have no command line, so Stratum no longer offers a terminal, a console or commands for them.
- Fix — A UniFi switch that is offline when it is added, or that its controller no longer reports, is now an active issue.
- Fix — While a UniFi console cannot be read, its switches no longer count as up.
- Fix — Ports without a link no longer make the total on the NOC dashboard look incomplete.
- How — `monitor.js` `total(sample, uplink)`; the uplink rate comes from `latest.unifi_member`. `app.js` `unifiSwitch`, `unifiClients`, `unifiDetail` (reads `latest.unifi.classic` of the console) and `d.unread` in `setDevices`. `gateway.NO_CLI` in `unavailable()` refuses every console route. `unifi_members.sync` calls `watch` for a new and for a missing member.
- API and data — none. Migrations: none. SSH logins stored earlier for UniFi switches stay in `console_access` unused.
- Checks — Full suite on SQLite, joined: 3,262 passed, 40 skipped. The UniFi part of `tests/browser.cjs` and the switch page at 390 px in Chromium. The rest of `tests/browser.cjs` stops at `#console-key` (line 331), on main too. Not run: PostgreSQL, a real UniFi controller.
- Watch — A UniFi switch that was removed for good: see the entry above.
- Next — sam reviews; look at one real site.

## 2026-12-25 · Claude · A hosted UniFi controller with no port open to the internet

- Branch `claude/unifi-no-open-port` · base `9f2af1a` (main, 2026.12.25.4) · tip is the commit adding this entry. Not merged: waiting for sam's review.
- Feature — A UniFi controller hosted by another company needs no port open to the internet. Through Ubiquiti's cloud, with an API key from unifi.ui.com, Stratum now reads the same detail as a sign-in at the controller: each client's switch port and VLAN, port names and traffic, neighbors with both ports, and serial numbers.
- Feature — The sign-in step for a controller at its own address says that the Stratum server must reach that address, and offers Ubiquiti's cloud in one click for a controller that has to stay closed.
- How — Ubiquiti's connector forwards `/v1/connector/consoles/{id}/*path` to the console's `http://127.0.0.1/proxy/*path` (Site Manager API 1.0), so `…/network/api/s/<site>/stat/device` reaches the classic reads. `unifi_hosted.Classic.with_key` runs the reads of a user-name sign-in (`Classic.reads`, nine requests a site, well under Ubiquiti's 100 a minute per console) with the key, for the cloud and for a key at the controller; `drivers.UniFi.collect` tries it first for a hosted address and reads the Network API alone, as before, when the controller refuses. `Classic.sample` takes `sign_in=`.
- Fix — A UniFi switch page no longer shows link and speed only because the reads ran out of time: the list with port names, VLANs, traffic, neighbors and learned addresses is read first, on its own. The result says whether the console answered it.
- Fix — UniFi switches, gateways and access points show a serial number with every way of signing in.
- How (fixes) — In `drivers.UniFi.read` the classic reads (`stat/device`, then `stat/sta`, `stat/health`) run right after the device list, each with its own time limit and none depending on another; before, they ran last, in a chain, after two requests per device. `unifi.classic` is `full`, `refused` or `timeout`. `assemble` sets `serial` from the MAC address (a UniFi serial is the MAC in upper case without colons) when `stat/device` gave none.
- Fix — A UniFi device keeps one identity however a poll reads it: the classic read with a key uses the Network API's device ids (`Classic.network_ids`), so a poll that falls back to the Network API does not add every switch a second time, and port changes (`unifi_config.member_site`) still find the device.
- API and data — `unifi.classic` (optional in `remote_results`); `unifi.devices[].serial` is always set. `Classic.retried`, `Classic.rows`, `Classic.session`, `UniFi.client`, `UniFi.legacy` and `UniFiHosted` are unchanged. Hosted controllers are still read by the Stratum server only, never through a site connector.
- Migrations: none.
- Checks — `test_unifi_hosted.py`: a simulated Ubiquiti connector in front of a simulated UniFi OS controller gives every detail in nine requests and the key goes to api.ui.com only; a console that refuses the classic reads is still read. The whole suite and `ruff check .`. The two changed steps in Chromium. Not run: the real api.ui.com. Whether a real console takes a Site Manager key on the classic paths through the connector is the open point; the fallback covers a refusal.
- Watch — A UniFi Network Application without UniFi OS (the Java install, usually port 8443) is not served by Ubiquiti's connector. For that one the port must stay reachable from the Stratum server, or the host moves it to UniFi OS Server. A site connector beside the controller would be the third way (`site_relay.py` could carry it), not built: sam has no access to that host.
- Next — sam adds the MTX controller with a unifi.ui.com key; read the console's page for which detail arrived.

## 2026-12-25 · Claude · Phone app: security review and fixes

- Branch `claude/mobile-app-security` · base `bbd1023` (main) · tip is the commit adding this entry. Waits for sam's combined release; not for main before that.
- Fix — Changing a password, logging out other sessions, turning on two-step sign-in, and disabling or signing out an account now also stop the alerts on that account's phones. Before, a phone added with a stolen session kept getting alerts. Turn alerts on again in the phone app afterwards.
- Fix — When somebody else signs in on a phone, it no longer gets the alerts of the account before.
- Fix — Signing out of the phone app works when alerts were already removed elsewhere, and for an account that has no access left.
- Fix — Choosing which alerts a phone gets no longer moves it to the organization on the screen.
- Fix — At a site with a connector, a port change, bounce or quarantine that ran while the switch was being polled was reported as "The site connector is too old", although it went through. Its real result is shown now.
- How — `tenancy.forget_phones` goes with every place that ends all sessions of an account (also the host commands in `db.py` and `cf_access.py`, `sso.denied`, and a sign-in method that is turned off). A session through a customer's Cloudflare Access address lists only that customer's phones. `port_config.rides`: only a poll that carries a port job settles it; the marker `poll` is in `port_jobs.job`. `site_jobs.execute` keeps the port outcome when the poll after it fails.
- API and data — `POST /account/sessions/revoke` also returns `phones`. Migrations: none.
- Checks — Full suite on SQLite: 3,264 passed, 40 skipped, none failed. PostgreSQL: the seven files about the app, ports, connectors, sign-in, accounts and quarantine (149 passed). New `tests/phone_app.py`: 10 click-throughs in Chromium at phone size against a real server. Not run: WebKit or Firefox, a real phone, a real push service, a real switch.
- Watch — Blocking somebody only at the identity provider does not stop their phone alerts until they try to sign in: disable the account in Stratum. If a browser changes its push address while the app is closed, alerts stop until the app is opened.
- Next — A real iPhone and Android phone over https: install, a test alert, Acknowledge on the notification (Android), sign-in through Microsoft inside the installed app, one bounce of a spare port.

## 2026-12-25 · Claude · A connection test that names the step that fails

- Branch `claude/firewall-connection-test` · base `9f2af1a` (main) · tip is the commit adding this entry.
- Feature — Test connection works for firewalls, SNMP switches and UPS units, when adding one and on the page of one already added. It shows each step: which connector ran it, whether the address, SNMP, the SNMP sign-in, the HTTPS API and the token work, and how many FortiAPs and FortiSwitches the token lists.
- Feature — A test that nobody runs says whether the site connector is offline, busy or not paired.
- Fix — A firewall that stops answering SNMP during a poll, or is too slow, keeps what was read and shows the reason. Before, the whole poll was lost.
- Fix — SNMP reasons tell apart a device that is silent, one that ignores the sign-in, one that stopped answering and a wrong community.
- How — `drivers.SnmpSteps`, reached through `ConnectionMonitor` for every platform whose driver is an `SnmpFirewall`. SNMPv3 discovery needs no user, so it separates a blocked port from a wrong sign-in: a FortiGate stays silent for an unknown user. No ICMP, only TCP and UDP. `platforms.SNMP_API` platforms now have `CHECK`.
- API and data — `POST /devices/{id}/check` (administrators, the stored sign-in, same limits as `/devices/test-connection`). A check result can hold `steps` and has `polled_from`. Migrations: none.
- Checks — new `test_connection_steps.py`, one test of it through a real hub and connector process and its relay. Real Net-SNMP agent and Chromium at 1376 and 390 px. Not run here: the whole suite, PostgreSQL, a real FortiGate.
- Watch — The server runs the test and the site connector passes the packets on, so a connector without the relay gets none and the page says it may be updating. SNMP privacy is AES-128 only.

## 2026-12-24 · Claude · Passwords stay on the server, never at a site

- Branch `claude/server-side-sign-in` · base `3b031e6` (`claude/release-signed`) · tip is the commit adding this entry. Approved for main by sam on 2026-12-25. The signed outer installs did not change (`outer_build.py check`), so it needs no new signature.
- Feature — Device passwords no longer leave the server. Stratum signs in to the devices of a site itself, and the site connector only passes the encrypted connections on. This covers polling, tests, port changes, the console, backups, software updates, SNMP traps, RADIUS, firewall and UniFi changes, and the API keys of UniFi consoles.
- Feature — Sites > Connectors has a new section, Device sign-ins, with the certificate authorities and SSH host keys trusted at a site.
- Fix — A UniFi console at a site with a connector now shows why it cannot be read. Before, a console that was offline or refused the key kept its last good state.
- How — A connector opens a second authenticated link and says `relay` (`connector_link.Edge`, `connector.relay_link`). `site_relay.py` runs the usual drivers (`site_jobs.py`) in a thread whose event loop can only connect through the site of the job. `connector_hub.exchange` is what a connector sees and never holds a secret; `connector_hub.work` holds them and is called in the hub process only. Traps and RADIUS accounting arrive unread (`sealed`) and are checked in `syslog_intake.open_traps` and `radius_collector.opened`; `hub_traffic.Tally` puts refusals back into the listener view.
- API and data — `GET`/`POST /connectors/trust` (organization administrators). `GET /connectors` has `relay` per connector. `STRATUM_SITE_POLLS` is 3 unless set in `compose.yaml` too (was 1).
- Migrations: **140** `site_connectors.relay_seen`, `site_trust`.
- Checks — Full suite on SQLite on top of `claude/release-signed`: 3,239 passed, 40 skipped, none failed. PostgreSQL, on the tip before that merge: the 39 files that touch connectors, polling, traps, RADIUS, firewalls, UniFi and ports (1,049 passed). `test_site_relay.py` records everything a real hub and connector tell each other and finds no secret in it. A connector of `580fabb` updated itself from the new hub: device traffic after 7 s, first poll after 10 s, on one computer. A connector installed with the code of 2026-12-19 (launcher API 1) did the same. The Device sign-ins section in Chromium at 1100 and 390 px. Not run: an image build, a real connector install, real devices, a slow line
- Joined with `claude/firewall-rest-first` (`7ffda79`) on 2026-12-25, after sam approved this branch for main: `test_a_fortigate_is_read_over_rest_from_the_server` reads a simulated FortiGate through a real hub and connector while SNMP is silent. The token reaches only a confirmed certificate and never the connector.
- Watch — A connector that has not updated gets no passwords and no work, so its site is not polled until it has. Cisco Business and FortiSwitch have no undo of their own, and the connector can no longer put old settings back there. Remote ChangeGuard still uses an account typed in at the site. SNMPv2c communities pass the connector readable. RADIUS accounting is not answered while the server cannot be reached.
- Next — sam reviews; try one real site with a spare switch; measure poll time and hub CPU over a slow link.

## 2026-12-24 · Claude · Installer versions for the release with intrusion detection

- Branch `claude/next-signed-2` · base: the merge of `claude/intrusion-detection` and `claude/fortigate-snmp-source` onto `580fabb` (main) · tip is the commit adding this entry. The Windows installers are built, and sam signed `windows`, `docker` and `native` on 2026-12-25 (UTC). The signed commit is on `claude/signed-intrusion-release`.
- How — `WINDOWS`, `DOCKER` and `VERSION` are 2026.12.24.25, the release of this commit, and the Docker and Linux packages are rebuilt. Nothing in `outer_build.inputs()` may change without a new build and signature.
- API and data — none. Migrations: none.
- Tests — `test_workflows.py::test_guard` looked for `Gi2` in an encrypted text, where random letters can spell it. It now looks for it in quotes.
- Next — Main.

## 2026-12-24 · Claude · Intrusion detection on decrypted traffic

- Branch `claude/intrusion-detection` · base `7543fa6` (`claude/decrypted-traffic`) brought up to main `eabece3` · tip is the commit adding this entry. Not merged: sam decides. **Needs a signature**: `compose.connector.yaml` and `site-service.sh` are in `outer_build.inputs()`. All three versions are raised, because `outer_version.py` is in every install: build and sign `windows docker native`. Until then `test_the_shipped_install_is_signed_and_current` and the tests that read the installers fail.
- Feature — Security › Intrusion detection compares the decrypted traffic of a FortiGate or Palo Alto with the free Emerging Threats Open rules and with your own rules. It names the client, the site and the rule, can alert on serious matches, and recommends those clients for quarantine. It detects and does not block, needs a site connector in Docker with 1 GB of free memory, and is off until an administrator turns it on.
- How — The server downloads the rules daily while a site uses them (`intrusion.refresh`), keeps about 25,000 that can match this traffic, and names their checksum in the site config. The connector fetches them with the hello `rules:<sha>`. `packet_probe.Engine`, in the capture service, writes them to a folder shared with the container `ids` (no network, no rights, read-only) and passes packets through a pipe. `_match()` is the only place that sees a match's content. The first quarantine kind that is recommend only: `intrusion` in `auto_quarantine.py`.
- API and data — `GET /intrusion`, `GET /intrusion/matches`, `POST /intrusion/settings`, `/intrusion/rules`, `/intrusion/rules/{sid}/delete`, `/intrusion/ignored`, `/intrusion/ignored/{id}/delete`, administrators only; own rules need an administrator of the whole organization. Site config key `decrypted.intrusion`, batch key `matches`, status key `engine`. Alert kind `intrusion`. Installer option `STRATUM_IDS=1/0`.
- Migrations: **139** (`intrusion_rules`, `intrusion_sites`, `intrusion_custom`, `intrusion_matches`, `intrusion_ignored`, `intrusion_gaps`).
- Checks — Full suite on SQLite on top of `eabece3`: 3,152 passed, 40 skipped, 5 failed (`test_outer_build` signed_and_current ×3, `test_connector_downloads`, `test_an_installed_agent_updates_itself_through_its_connector`); the 5 wait for the signature. `test_intrusion.py` also on PostgreSQL. With the real Suricata 8.0.9 and 25,877 rules: 218 MB of recorded browsing and downloads gave no match; 9,441 requests built from the rules, 95% found over HTTP/1 and HTTP/2, also through the capture and engine containers of `compose.connector.yaml`; the engine killed, paused, restarted, out of memory and with broken rules; 3 Gbit/s. The page in Chrome on desktop and phone width. Not run: a real FortiGate or Palo Alto, `install-site.sh` with a real Docker, arm64.
- Dependable — Every minute `Engine.check` sends a request of its own through the engine; without the match it is not "running". `intrusion.report` keeps when it last worked and writes `intrusion_gaps`; the alert kind also reports a site without detection. A rule set that does not start twice is replaced by the last good one (`Mirror._judge`). `https://example.com/stratum-detection-test` behind the firewall shows a match.
- Watch — A new rule set or an own rule restarts the engine, which takes up to a minute. Loading needs about 700 MB. The image comes from Docker Hub on the connector's computer. Connectors as a Linux service and on Windows cannot run the engine.
- Next — Signature, then a real firewall. Then look at which rules are noisy there.

## 2026-12-25 · Claude · Tests that failed by chance

- Branch `claude/next-main` · base: the merge of `claude/firewall-rest-first` onto `944a43c` (main) · tip is the commit adding this entry.
- How — Three tests depended on random values: which of two due devices is polled first (`test_connectors.py`), `8001` inside a random checksum (`test_ports.py`) and `Gi2` inside encrypted text (`test_workflows.py`). The product did not change.
- API and data — none. Migrations: none.
- Watch — `claude/next-signed-2` waits for sam's signature and `claude/server-side-sign-in` for sam's approval. Neither is in this release.

## 2026-12-25 · Claude · Read a FortiGate over REST when SNMP is silent

- Branch `claude/firewall-rest-first` · base `944a43c` (main) · tip is the commit adding this entry.
- Fix — A FortiGate with a REST API token is read over that when SNMP does not answer: its state, interfaces, routing, FortiSwitches, FortiAPs and their clients. The SNMP problem is shown separately. Before, the token was never tried.
- Fix — The certificate of a FortiGate can be trusted while SNMP fails.
- Fix — An SNMPv3 device that answers but ignores the sign-in says so, instead of No SNMP answer.
- How — `SnmpFirewall.without_snmp` runs after an SNMP failure, for platform `fortigate` with a token: `FortiSystem` alone first (certificate and token), then `FortiFabric`, `FortiOSRouting`, `FortiClients` and, when due, `FortiRules`. The result is `partial` with a reason. The hub adds `polled_from` to it.
- API and data — no new fields. Migrations: none. Connectors take the new `drivers.py` as a normal code update; no signed file changes.
- Checks — new tests in `test_fortinet.py` and `test_snmp_query.py`.
- Watch — Not tried on a real FortiGate. An interface the REST monitor gives no link state for (tunnels, SSIDs) is left out. Tunnels and HA stay on SNMP.

## 2026-12-24 · Claude · Say who ran a failed poll, and keep quiet about a stored token

- Branch `claude/fortigate-snmp-source` · base `eabece3` (main) · tip is the commit adding this entry.
- Fix — A firewall that does not answer SNMP no longer asks for a REST API token or API key that is already saved, and Edit can remove a saved one while SNMP fails.
- Feature — A failed poll says where it ran from: the site connector with its address, or the Stratum server.
- How — the API is read after SNMP answers, so an error result has no `api_read`; `firewall.js` took that for no token. The hub adds `polled_from` to error results (`connector_hub.accept`, `poll.from_server`), so connectors need no update.
- API and data — `latest.polled_from` `{connector, address}` on failed polls, both null for the server. Migrations: none.
- Checks — new tests in `test_connectors.py` and `test_firewall_vendors.py`; see the thread for the runs.
- Watch — The edit form shows "Remove the stored token" on any failed poll, also when none is stored: removing nothing is harmless.

## 2026-12-24 · Claude · The icon on an empty Connectors page

- Branch `claude/combined-1224c` · base: the merge of `claude/unifi-config` on `claude/combined-1224b` · tip is the commit adding this entry.
- Fix — The Connectors page shows its icon when there are no connectors yet.
- How — `connectors.js` asked for an icon named `server`, which `icons` in app.js does not have.
- API and data — none. Migrations: none.
- Tests — `test_unifi_hosted.py::test_two_customers_with_the_same_private_addresses` failed about every second run: it expected the first console to be polled first, but the ids that decide it are random.
- Checks — every page of the menu opened in Chromium at desktop and phone width, no errors.

## 2026-12-24 · Claude · Change UniFi through its controller

- Branch `claude/unifi-config` · base `d5f64cf` (main) with `claude/firewall-config` and `claude/unifi-add-choice` merged in · tip is the commit adding this entry. Not merged: waiting for sam's review.
- Feature — An administrator can change the ports of a UniFi switch, its networks and its Wi-Fi from Stratum, for a console on site, a hosted controller and Ubiquiti's cloud. Every change goes through the UniFi controller, so it is still there after a restart. It is off until it is allowed for that controller.
- Feature — **What works here** on a UniFi console lists what Stratum cannot change and why. The Remote console of a UniFi device says that what is typed there is lost.
- How — `unifi_config.py` has the controller calls and one adapter each for ports, networks and Wi-Fi, run through `drivers._port_guarded` (read, compare, send, read back, wait until the switch reports again, restore). Ports use `rest/device` `port_overrides`, because the published Network API cannot set them. `unifi_settings.py` is the hub side. Hosted and cloud controllers are always written by the hub, so their sign-in never reaches a site connector.
- API and data — `GET/POST /devices/{uid}/unifi-config`, `POST …/unifi-config/read`, `POST …/unifi-config/access`; approvals kind `unifi`; the switch that allows changes is the `config` column of `firewall_access`; connector release module `unifi_config.py`. Fixed on the way: `approvals.advance()` left out the kind `firewall`.
- Migrations: none.
- Checks — The whole suite on SQLite: 2,947 passed, 40 skipped, 2 failed (the capability matrix and a list of platforms, both corrected); after the last fixes every file that touches UniFi, ports or the registry ran again and passed (942). `ruff check .`. The new pages in Chrome on a simulated console, desktop and phone width. `test_unifi_config.py` covers five ways in: console, cloud, hosted with a key, user name on the Network Application and on UniFi OS. Ports, networks and Wi-Fi with a user name also ran on a lab UniFi Network Application 10.6.111. Not run: PostgreSQL. `tests/browser.cjs` stops at the console setup step (line 331) here, and does the same on main; its UniFi enrolment step now answers the new question. Found and fixed: `drivers.port_channel` took "Port 4" for a port-channel.
- Watch — Not tried: a real console, a live switch, changes with a real API key or through api.ui.com. The controller's own API is not documented by Ubiquiti and can change in a release.
- Next — Try it on a spare port of a real UniFi switch.

## 2026-12-24 · Claude · Approved firewall changes wait their turn

- Branch `claude/combined-1224b` · base: the merges of `claude/meraki-networks`, `claude/unifi-add-choice`, `claude/simple-site-setup` and `claude/wireless-config` on `claude/combined-1224` · tip is the commit adding this entry.
- Fix — An approved change to a firewall that is busy with another change is sent when the firewall is free. Before, it stayed at Approved until its approval ended.
- How — `approvals.advance` had its own list of kinds without `firewall`; it now uses `SENT_ON_APPROVAL`.
- API and data — none. Migrations: none.
- Checks — `test_firewall_config.py::test_an_approved_change_waits_for_a_busy_firewall` failed before the fix and passes now; see the merge for the full suite.

## 2026-12-24 · Claude · Configure the Wi-Fi of a Catalyst 9800

- Branch `claude/wireless-config` · base `d5f64cf` (main) · tip is the commit adding this entry. Not for merging before sam has tried it on a lab controller.
- Feature — An administrator can change the Wi-Fi of a Catalyst 9800 in Stratum: networks and their security, policy, site and RF tags, their profiles, and the name, location, tags, channels, power and restart of access points. The review says how many devices lose Wi-Fi, and the old settings go back when a change goes wrong. It is off until it is allowed for that controller.
- How — `drivers.wifi_job` reads and changes one item over RESTCONF (fixed paths and fields, YANG models of 17.3 to 17.18): read, compare with the review, send, read back, put the old entry back. A network or policy profile that is on goes off for its change. `wireless_config.py` plans, warns and queues it as a `port_jobs` row with port `(Wi-Fi)`. A Wi-Fi password is sealed in the job, removed when it ends, and never in the review, approval or audit log.
- API and data — `GET/POST /devices/{uid}/wireless-config`, `POST …/wireless-config/read`, `POST …/wireless-config/access`; approvals kind `wireless`; capability `wireless_config`.
- Migrations: 138 `wifi_access`. 137 is `claude/firewall-config`, 136 `claude/decrypted-traffic`, 135 `claude/connector-projection`.
- Checks — Whole suite on SQLite, none failed. PostgreSQL 16: the Wi-Fi, approvals, offboarding and port configuration files, not the whole suite. New: `test_wireless_config.py` (a simulated controller that keeps what it is sent and refuses what the model does not allow) and `tests/wireless_config.cjs` in Chrome, also at a phone width. Not run: a real controller, a real connector process, Docker, `tests/browser.cjs`.
- Watch — Not tried on a real controller. Some 17.3 releases stop broadcasting a network after a change to it, by reports of others (CSCwa76898): check that it is on the air again. `claude/firewall-config` edits the same lists in `port_config.py`, `approvals.py`, `approvals.js`, `api.py`, `offboard.py`, `index.html`, `app.js` and `style.css`; keep both sides.
- Next — A lab controller: the location of one access point, then a network that no policy tag has, then the security of a network on the air.

## 2026-12-24 · Claude · Simpler sites, organizations and connectors

- Branch `claude/simple-site-setup` · base `claude/combined-1224` (`1ddf4b4`) · tip is the commit adding this entry. Not for main until the coordinator says so.
- Feature — Add a site straight from the site list at the top of the menu. The form asks for a name and an address, then offers to set up a connector or add a device.
- Feature — Adding an organization is one short form instead of six steps, with an optional first site and first administrator, and the organization is open right away.
- Feature — Connectors have their own page under Overview: every connector with its state and version, the sites without one, and Add connector.
- Feature — Sites is in the menu, and each row on Sites and Organizations has Open and one menu for everything else.
- Feature — An organization left in Onboarding drafts can be opened to its people with one button.
- Fix — Discarding an onboarding draft works again.
- API and data — `GET /connectors/overview` (organization administrators, own organization). `POST /organizations` takes an optional `site`. `POST /onboarding/{tenant}/finish?skip=true` leaves out the remaining steps.
- Console — `addOrganization`, `editSite`, `siteReady`, `rowMenu`, `moreOptions` in app.js; `editor()` has an `after` callback. Download connector moved from Sites to Connectors. The six-step wizard stays behind "Use the guided setup".
- Migrations: none.
- Checks — Full pytest suite on SQLite on the earlier combined tip `5b54443`: 2,976 passed, 40 skipped, 5 failed. The 5 need the signed installers and fail the same way without this branch. After moving to `1ddf4b4`, the tests of the changed areas again. `tests/tenancy.cjs` (rewritten for these pages) passes. Ruff, `node --check`. Not run: PostgreSQL, image build, pairing a real connector.
- Watch — `tests/browser.cjs` already stopped at its console-key step (line 330) on the base commit, before the pages changed here; its later steps were updated but could not be run.
- Next — merge main once today's features are in; sam reviews.

## 2026-12-24 · Claude · UniFi: one question in Add device, and the client detail of a Cisco switch

- Branch `claude/unifi-add-choice` · base `ff0be72` (`claude/unifi-hosted`) · tip is the commit adding this entry. Not merged: waiting for sam's review.
- Feature — Add device asks one question for Ubiquiti: is the UniFi equipment managed through Ubiquiti's cloud, by a controller hosted somewhere else, or by a console on the site's own network. Each answer opens the right setup. **Something else, or I am not sure** explains how to tell, and what to do with a switch that has no controller.
- Feature — A UniFi switch now shows what a Cisco switch shows: every address learned on each port with its VLAN, IP address and name, neighbors with the port on both ends (other vendors' switches included), its serial number, and the traffic of each client over time. This needs a sign-in at the controller (user name and password, or its API key); Ubiquiti's cloud does not report switch ports or VLANs of clients.
- How — `drivers.UniFi.legacy_devices` reads serial, port names and rates, `lldp_table` and each port's `mac_table` from legacy `stat/device`; `assemble(legacy=)` merges them, `neighbors()` shapes LLDP like every switch, and `wired()` fills a missing port or VLAN from the port MAC table and adds addresses that are not listed clients (never from an uplink or a port with an LLDP neighbor, never a wireless client, never an address seen on two edge ports). The key path now reads `stat/device` whenever the legacy reads answer, not only with wireless clients. `unifi_members.sync` sets `learned_count` and `mac_count` and calls `talkers.store` for each member (`traffic`). `enroll.js`: `unifiQuestion`, `unifiWay`; `unifiHosted.open(site, where)` skips its first step when Add device already asked.
- Fix — A UniFi switch on a hosted controller is no longer left out when another customer uses the same private address.
- Fix — Wired clients of UniFi switches show on Clients and VLANs.
- How (fixes) — `unifi_members.hosted_address` stores `<ip>/<UniFi id>` (or `none/<id>`) when the plain address is taken on the collector, the convention `claude/meraki-networks` uses with the serial; `app.js` `setDevices` shows only the address. `learned_count` is set in `sync` (the same effect as the three lines in `claude/meraki-networks` 831d593: keep this branch's version in a merge).
- API and data — `unifi.devices[]` may carry `serial` and `neighbors`; UniFi ports may carry `name`, `vlan`, `rx_bps`, `tx_bps` (all optional in `remote_results`, so older connectors still validate). `UniFi.legacy`, `Classic.retried`, `Classic.rows`, `UniFi.client` and `UniFiHosted` keep their signatures. `unifi_lab.Controller` rows gain `serial`, `lldp_table`, `is_uplink` and `mac_table`.
- Migrations: none.
- Checks — `test_unifi_hosted.py` (the setup test now checks neighbors, serial, MAC counts, the port MAC table, that nothing from an uplink is attributed, and top talkers); the whole suite and `ruff check .`; the question in Chromium, desktop and phone widths. Not run: a real controller. The `mac_table` and `lldp_table` field names follow what UniFi controllers return in `stat/device`; confirm them on the first real read.
- Watch — A hub older than this release rejects a newer connector's UniFi result because of the new optional fields: the hub is updated first, as always.
- Next — Read tagged VLANs per port (port profiles), spanning tree state and port error counters from `stat/device`.

## 2026-12-24 · Claude · Match Meraki networks to sites, with a guided setup

- Branch `claude/meraki-networks` · base `ff0be72` (`claude/unifi-hosted`) · tip is the commit adding this entry. Not merged: `claude/unifi-hosted` goes first, then sam's review.
- Feature — Meraki customers can be added with one API key: Add device, Cisco Meraki, Match networks to sites opens a guided setup that lists every network of every organization the key reaches and lets you match each one to a site, or create the sites in one click.
- Feature — Each matched Meraki network brings in its switches, MX appliances, access points, SSIDs, wired and wireless clients, and its VLANs with their subnets. The first read runs at once and the setup shows the counts as they arrive.
- Feature — Update API key on a Meraki network changes the key for every network that used the old one.
- Feature — The VLANs page shows the names and subnets that UniFi and Meraki report for their VLANs.
- Fix — Wired clients of UniFi and Meraki switches appear on Clients and VLANs.
- How — Platform stays `meraki`; a matched network's address is `<api host>/<organization>/<network>`, its secret `[organization, key]`. `meraki_networks.Networks` reads what is organization-wide once and shares it in memory between the networks that use the same key (a shielded task, so a poll that runs out of time leaves the read for the next one); clients are read per network, VLANs and neighbors every 15 minutes. `meraki.Pace` spreads all requests to 5 a second per organization with a burst of 8, and a `429` holds back every reader of that organization. `/networks/{id}/wireless/ssids` is not used: it returns passphrases. `meraki.sync` keeps the members of a matched network at its site, and adds `/<serial>` to a member's address when another customer has the same private address on the hub (`UNIQUE(collector,address)`); `syslog_intake.Directory` and the console strip it. `unifi_members` and `meraki.sync` now set `learned_count`, without which the console hid wired clients.
- API and data — `POST /meraki/networks/discover` (`host`, `password`), `POST /meraki/networks` (201, `{"added":[...]}`), `POST /meraki/networks/{id}/key` (`{"status","updated","left"}`); administrators without a site scope only, audited. `GET /meraki_networks.js`. A matched network's `meraki` has `scope: "network"`, `aps`, `others`, `vlans`, `wireless_clients`. Whole organization entries are unchanged.
- Migrations: none.
- Checks — The whole suite on SQLite in four parts (2,842 passed, 40 skipped; `test_registry.py` failed on the stale matrix in docs/drivers.md, regenerated and passed), with 17 tests in `test_meraki_networks.py` against `meraki_lab.Dashboard` (paging, 401, 429, API turned off, shared reads, two customers with the same addresses, key change); `ruff check .`; the walkthrough in Chromium on desktop and phone widths, also with 126 networks in 63 organizations. Not run: a real Meraki dashboard, PostgreSQL.
- Watch — One request budget per process: the API (listing) and the poller (reading) each pace themselves, together at most Meraki's 10 a second. A member of a hosted UniFi site whose LAN address another customer already uses is still skipped with a note; the serial suffix used here would solve that too.
- Next — One run with a real read-only Dashboard API key, then adjust field mapping to what the real dashboard returns.

## 2026-12-24 · Claude · Organization administrators manage their own connectors

- Branch `claude/org-admin-connectors` · base `d5f64cf` (main) · tip is the commit adding this entry. Not for main until the signed release is in.
- Feature — Administrators with Full access to an organization can set up, update and remove the site connectors of their own organization.
- Feature — Getting started shows the site connector step to organization administrators too.
- API and data — Every `/connectors` route that needed a platform administrator now takes `require_admin(organization=True)` (`connectors.py`, `connector_updates.py`, `receiver_ports.save`). Site administrators stay refused. `GET /connectors` leaves `hub` dates and `setup.server_networks` empty for organization administrators. `GET /setup-guide` returns all steps. The console uses `organizationAdmin` (app.js).
- Migrations: none.
- Checks — Full pytest suite on SQLite (2,797 passed, 40 skipped), with a new test of every connector route for organization, site, read-only and other-organization accounts. Ruff, `node --check`. Chromium as two organization administrators and a site administrator. Not run: PostgreSQL, image build, pairing a real connector.
- Watch — A connector's host holds the sign-in details of its site's devices in memory, so Full organization access now reaches them (docs/connectors.md, Who can manage connectors). An organization without networks still needs a platform administrator first.
- Next — sam reviews; merge after the signed release.

## 2026-12-24 · Claude · Sign-in says why no organization opens

- Branch `claude/sign-in-no-organization` · base `d5f64cf` (main) · tip is the commit adding this entry. Not merged: a signed release goes in first, and sam approves the merge.
- Fix — When an account signs in but has nothing to open, the sign-in page says why and who can fix it: an organization still being set up, a suspended organization, or no site it can open. Before, it said only "Organization access unavailable".
- Fix — Reloading the sign-in page after that no longer shows "Server unavailable" with the form locked, so another account can sign in.
- How — `tenancy.closed_reason` gives the text, only when the request names no organization, and only from the account's own memberships. A request that names an organization still gets the old text. Who gets in is unchanged. `connect()` in `app.js` treats a 403 that is not from Cloudflare Access as signed in with nothing to open.
- API and data: the `detail` text of the 403 changed, not its status.
- Migrations: none.
- Checks — the administration, organization, isolation, onboarding, Cloudflare Access, SSO, app and phone tests on SQLite (104 pass, before a last one-line change to `app.js` that these tests do not cover); a Chromium run of a draft organization's administrator: sign-in, reload, then another account. The full suite and PostgreSQL were not run.
- Watch — `CHANGELOG.md` and `releases.js` are generated here with the next build number. After the signed release merges, generate them again on the new main.
- Next — The console has no button to suspend or reopen an organization (`POST /organizations/status` only).

## 2026-12-24 · Claude · UniFi hosted and cloud controllers, with a guided setup

- Branch `claude/unifi-hosted` · base `d5f64cf` (main) · tip is the commit adding this entry. Not merged: waiting for sam's review, and for release 2026.12.24.7 to be in first.
- Feature — A UniFi controller that is hosted elsewhere can be added without anything at the customer's site: **Add device → Ubiquiti → UniFi hosted or cloud controller** opens a guided setup that signs in, lists the controller's sites and lets you match each one to a site in Stratum, or create the sites in one click.
- Feature — Three ways to sign in, each with instructions next to the fields: an API key from unifi.ui.com, a user name and password on the controller, or the controller's own API key. Paste the controller's address as it is in your browser; Stratum finds the port.
- Feature — Each matched UniFi site brings in its switches, gateways, access points, wired and wireless clients, and its networks and VLANs. The first read runs at once and the setup shows the counts as they arrive.
- Feature — **Update sign-in** on a hosted UniFi console changes the password or key for every site of that controller at once.
- How — Platform stays `unifi`. A hosted console's `devices.address` contains a slash (`drivers.UniFiHosted`): `api.ui.com/<console>/<site>` or `<host>[:port]/<site>`; the stored user is `@key` or the admin name, with `;pin=` for a confirmed self-signed certificate. One console device per UniFi site. `unifi_hosted.py` holds discovery (`SiteManager`, `Direct`, `Classic`), enrolment and sign-in rotation; `Classic` translates the controller's session API into Network API rows and ends in the new `UniFi.assemble`, so both paths build one sample. Hosted consoles are claimed by the hub poller only (`poll.py`, `connector_hub.claim_poll`), and their members' LAN addresses are exempt from `MANAGEMENT_CIDRS` (`unifi_members.usable`, `tenancy.NOT_CLOUD`). `drivers.hosted_reachable` allows only public addresses or ones inside `MANAGEMENT_CIDRS`, HTTPS only, certificate read before any secret is sent. Every UniFi request sends `User-Agent: Stratum UniFi reader`.
- API and data — `POST /unifi/hosted/discover` (`mode` `cloud`/`key`/`login`, `address`, `username`, `secret`, `pin`), `POST /unifi/hosted/sites` (201, `{"added":[...]}`), `POST /unifi/hosted/{id}/sign-in`; administrators without a site scope only, 12 tests a minute, audited. `GET /unifi_hosted.js`. A hosted sample's `unifi` has `hosted`, `sign_in` and `networks`; hosted switch ports carry `name`, `vlan`, `rx_bps`, `tx_bps`. Local consoles and the `remote_results` contract are unchanged.
- Migrations: none.
- Checks — `test_unifi_hosted.py` (30 tests) against `unifi_lab.Cloud` and `unifi_lab.Controller`, including certificate confirmation over real TLS; the whole suite and `ruff check .`; the walkthrough in Chromium on desktop and phone widths against the simulators. Not run: a real hosted controller, the real `api.ui.com`, PostgreSQL.
- Watch — The classic reads through the Ubiquiti cloud connector with a Site Manager key are assumed to be refused and are tolerated when they fail. Two switches with the same name at different UniFi sites of one organization get a suffix from their UniFi id. A member whose LAN address is already registered on the same collector is skipped with a note (existing `UNIQUE(collector,address)`).
- Next — One run against sam's hosted controller with a View Only user, and one with a Site Manager API key; then adjust the classic field mapping to what the real controller returns.

## 2026-12-24 · Claude · Change a firewall from Stratum

- Branch `claude/firewall-config` · base `d5f64cf` (main) · tip is the commit adding this entry. Rough first version, not for merging before sam has tried it. Nothing in `outer_build.inputs()` changed: the two site modules travel only in the connector release (`connector_release.ADDED`), so no install needs a new signature.
- Feature — An administrator can add, change, move and remove rules, addresses and services of a FortiGate in Stratum, with a review first and the old settings back when it goes wrong. It is off until it is allowed for that firewall.
- Feature — The web page of a firewall opens through Stratum and the site connector, for the administrators you choose. It is off until it is allowed for that firewall.
- How — `firewall_device.py` has vendor-neutral items and one adapter for each make; it runs through `drivers._port_guarded` (read, compare, send, read back, reach the server, restore). `firewall_web.py` serves the pages on a host of their own in front of the whole app and pins the firewall's certificate; `firewall_tunnel.py` carries the connections over the console relay as text frames, because the Cloudflare Tunnel channel decodes every frame as text.
- API and data — `GET/POST /devices/{uid}/firewall-access`, `GET/POST /devices/{uid}/firewall-config`, `POST …/firewall-config/read`, `POST …/firewall-web`; `firewalls[].config` in `/firewall-rules`; approvals kind `firewall`; connector job kind `web`; `STRATUM_FIREWALL_WEB_URL`.
- Migrations: 137 `firewall_access`. 135 is `claude/connector-projection`, 136 is `claude/decrypted-traffic`.
- Checks — The whole suite on SQLite (2,860 passed; 3 tests of a paired connector failed because a release now carries two modules an install does not list, fixed in their fixtures and passed again). PostgreSQL: the firewall, approvals, offboarding, console relay and port configuration files; not the whole suite. New: `test_firewall_config.py` (a simulated FortiOS API that keeps what it is sent) and `test_firewall_web.py` (a local HTTPS server, straight and through the connector, plain and over the tunnel channel). Clicked through in Chromium on the same simulated firewall: allow, add an address, add a rule in place, switch off, open the page, and a phone width. Not run: a real firewall, a real connector process, Docker, Helm.
- Watch — Not tried on a real firewall. `SecureChannel.recv` in `connector_link.py` decodes everything as UTF-8, so the binary frames of a software image (`connector_hub.software_stream`) cannot arrive at a site that uses the tunnel transport; seen while reading, not changed here.
- Next — Try it on a spare FortiGate, then add Palo Alto.

## 2026-12-24 · Claude · Decrypted traffic from a FortiGate or Palo Alto

- Branch `claude/decrypted-traffic` · base `d5f64cf` (main) · tip is the commit adding this entry. Not merged: sam decides. Nothing in `outer_build.inputs()` changed, so no new installer or signature is needed.
- Feature — Security › Decrypted traffic shows which sites each client uses inside HTTPS, how much they move, and what needs a look: threat-listed sites, passwords in web addresses, downloaded programs, large uploads. It reads the decrypted traffic mirror of a FortiGate or the decryption port mirror of a Palo Alto on a network card of a Linux site connector. It never keeps contents, and it is off until an administrator turns it on.
- How — `packet_probe.py` gains `Observer` (TCP reassembly, HTTP/1, HTTP/2 with its own HPACK) and `Mirror`, which runs the reader as a child process or through the capture service (operation `observe`). `reduce()` is the only place that looks at header values, and secrets are not kept in the header tables. The connector sends sums under `decrypted`; `decrypted.py` stores them. The code sits in `packet_probe.py` because a new connector file would change the signed installs.
- API and data — `GET /decrypted`, `GET /decrypted/summary`, `POST /decrypted/settings`, `POST /decrypted/clear`, administrators only. Site config and connector message key `decrypted`. History kind `decrypted`: 7 days, 30 roomy.
- Migrations: **136** (`decrypted_sites`, `decrypted_usage`, `decrypted_findings`). 135 is taken for connector traffic per client site.
- Checks — Full suite on SQLite: 2,832 passed, 40 skipped, and the one failure (a test without a connector id) fixed and re-run with the files it touches. `test_decrypted.py`: 37, its server part also on PostgreSQL 16. Own HTTP/2 header decoding compared with the `hpack` library over 3,000 blocks, and traffic from the `h2` library read with packets reordered, repeated and lost. The page was used in Chrome at desktop and phone width with made-up figures. Not run: a real FortiGate or Palo Alto, a real mirrored line rate, a connector in Docker with the rebuilt capture service.
- Watch — A capture service from before this change answers "old": the page then shows the install command to run once. QUIC is not read. The destination MAC must stay broadcast, or a Docker host with IP forwarding could route the readable copy onward.
- Next — A real FortiGate, then a real Palo Alto. Then decide whether findings raise alerts or feed Suspicious clients.

## 2026-12-24 · Claude · Projected connector traffic per site

- Branch `claude/connector-projection` · base `d5f64cf` (main) · tip is the commit adding this entry. Not merged: waits for sam and for the signed release that goes in first.
- Feature — Connector traffic has a Projected view: how much each client site will send and receive over its connector in the coming months, with the likely range, month by month and by type of traffic.
- Feature — A site without history gets an estimate from its number of devices, and you can work out the traffic of a new site or of added devices before connecting them.
- How — `hub_traffic.record` runs at the end of `connector_hub.exchange`, when the reply is known, and adds one row per day and type to `connector_days`. `traffic_forecast.py` fits the full days with the trend of `capacity.py` and adds them up. Files sent outside check-ins (`send_file`) are counted as `software` and left out of the projection.
- API and data — `GET /traffic/projection?everyone=` and `GET /traffic/projection/site?site=&organization=`, Global administrators only. New history kind `connector_days`. `hub_traffic.TYPES` maps message keys to types; `decrypted` is reserved for `claude/decrypted-traffic`.
- Migrations: **135** (`connector_days`, filled from the 10-minute rows that are still kept).
- Checks — Full suite on SQLite: 2,828 passed, 40 skipped. PostgreSQL: `test_traffic_forecast test_hub_traffic test_history test_syslog`. The page in Chromium on desktop and phone with made-up days. Not run: the image build, a real connector.
- Next — Compare one day with the counters of a real site's router: the header sizes are calculated.
- Watch — `syslog_intake.accept_from_site` no longer records traffic itself; it leaves the counts in `remote["traffic"]` for the exchange. Every check-in writes one more row than before, plus one per type it carries.

## 2026-12-24 · Claude · Bugs found during testing

- Branch `claude/found-bugs` · base `d5f64cf` (main) · tip is the commit adding this entry. Nothing in `outer_build.inputs()` changed: no version, build or signature. Merges after `claude/cloudflare-update-build`.
- Fix — Switch software and installer updates reach a site connector that connects through Cloudflare Tunnel, or that keeps its key in a TPM or Windows key storage. Before, every download failed and the switch was not changed.
- Fix — The DHCP/DNS agents window follows an agent by itself while it is set up: it shows when the agent paired and when it first reported.
- Fix — A DHCP/DNS agent that just paired shows as waiting for its first report. Before, it showed as quiet or as no longer reporting.
- Fix — `stratum-site doctor` no longer reports a DNS problem when Stratum is reached at an IP address.
- Fix — A site connector that disconnects while Stratum answers it is no longer logged as a failure of the hub.
- How — `connector_link.SecureChannel.recv` decoded every message as UTF-8, while `connector_hub.software_stream` and `outer_stream` send bytes. A message of bytes now ends with the record mark `BINARY`, sent only to a peer that announced `"bin": 1` in the handshake; older peers get what they got before. `clientdetail.js` reads the list every 5 seconds while the window is open and draws only the list again. `client_identity.agent_state` is the one place for the state of an agent (also for `ipam.py`). `TunnelLink.send` raises `connector_hub.Closed` when the site left. The `doctor` change is the same one as on `claude/cloudflare-update-build`, here with a test.
- API and data — `GET /dhcp-servers` and `/ipam` have the agent state `starting`. Migrations: none.
- Checks — each fault was reproduced on `d5f64cf` first. `test_tunnel.py` downloads random, text-like and mixed images, whole and resumed, with the real connector and hub code over a loopback TLS proxy; `tests/dhcp_agents.cjs` in Chrome. Not run: a real Cloudflare Tunnel, a real switch, PostgreSQL.
- Watch — A connector needs this release itself before a download works. Connector code travels as text, so it arrives by itself; at a site set to manual updates an administrator installs it first. The signed installer packages (`outer:`) use the same download: a site behind a tunnel cannot take one before its connector runs this code.

## 2026-12-24 · Claude · A signed build with the fixes for sites behind Cloudflare

- Branch `claude/cloudflare-update-build` · base `d041e20` (`claude/update-download-agent`, with `claude/docker-lan-address`) · tip is the commit adding this entry. All three outer installs are 2026.12.24.7. The Windows installers are built, and sam signed `windows`, `docker` and `native` on 2026-12-24.
- Fix — A connector installed as a Linux service opens its ports for DHCP/DNS agents (TCP 6516), syslog over TLS (TCP 6514) and SNMP traps in ufw or firewalld, for the site's own networks only. Before, only syslog and flow records were let through.
- Fix — A connector that is already installed behind Cloudflare can be updated by hand: paste the install line from Sites > Connectors again. No new code is needed.
- Fix — An update of a Docker connector waits for a sign of life from the new version itself. One from the old version in the same second could count for it.
- How — `site-firewall.sh`: a port may be `6516/tcp`; TCP and trap rules only with `SITE_MODE=linux`, because Docker opens what it publishes past the firewall. Port 6516 follows the site's networks, never `SYSLOG_FROM`. `site-service.sh` applies the rules after a confirmed update, so connectors in the field get them. `site-update.sh` and `.ps1` stop the connector and remove `hub-contact` before they start a version. `install-site.sh` and `.ps1` run the installed `connector_enroll.py` with the client name `StratumConnector`. `stratum-site doctor` skips the DNS check when the hub is an IP address.
- API and data — none. Migrations: none.
- Checks — see the commit; `tests/site_service_lab.py` (real systemd), `tests/site_update_lab.py` with `sh` and PowerShell 7 (real Docker), `site-firewall.sh` with a real ufw on Ubuntu 24.04, and an install of 2026.12.24.3 updated by the new `docker.sh` against a test hub that refuses Python-urllib. Not run: a real Cloudflare Tunnel, real firewalld, Docker Desktop.
- Watch — `SYSLOG_FROM=none` now means no rules for records; the port for agents stays open to the site's networks.

## 2026-12-24 · Claude · Updating a connector by hand works through Cloudflare

- Branch `claude/update-download-agent` · base `cd718ff` (`claude/docker-lan-address`) · tip is the commit adding this entry. Signed in 2026.12.24.7, the entry above. It needed a signature: `connector_enroll.py` is in `outer_build.inputs()`, so `test_outer_build.py::test_the_shipped_install_is_signed_and_current` fails for windows, docker and native until a new version is built and signed. Not merged.
- Fix — `sudo stratum-site update` and running the installer again work for a site that reaches Stratum through Cloudflare. Before, Cloudflare refused the download and the update stopped with "Could not download install.sh (HTTPError)". A refused download now says whether Cloudflare or Stratum refused it.
- How — `connector_enroll.fetch` used urllib's default `User-Agent` (`Python-urllib/3.x`), which Cloudflare's browser check answers with 403. It now sends `StratumConnector`, the name the hub link uses. `connector_enroll.refused` words an `HTTPError` from the status and the `cf-ray`/`server` headers; nothing from the body is repeated.
- API and data — none. Migrations: none.
- Checks — `test_update_download.py`; `test_tunnel test_connector_keys test_connector_rotation test_site_install` pass. On sam's connector, `curl -A 'Python-urllib/3.12'` to `/stratum/site/install.sh` at connect.stratumnetops.com printed 403. Not run: the fixed download through a real Cloudflare Tunnel.
- Watch — Automatic updates are not affected: connector code and installer packages travel inside the hub link (`outer_update.Courier`), not over this download. Affected was only the update by hand, for Linux service and Docker connectors behind a tunnel. A connector in the field gets the fix with the next signed installer package, by itself.
- Next — Version in `outer_version.py`, build and sam's signature (the self-update thread).

## 2026-12-24 · Claude · A connector behind the tunnel reports its LAN address

- Branch `claude/docker-lan-address` · base `d5f64cf` (main) · tip is the commit adding this entry. `connector.py` only (connector code, which the server signs and sends by itself): nothing in `outer_build.inputs()`.
- Fix — A site connector that reaches Stratum through Cloudflare Tunnel now reports its address on the site network. Before, Stratum had none for it, so adding a DHCP/DNS agent ended in "No site connector to pair through". Connectors get this with the server upgrade, by themselves.
- How — `connector.lan_address(ws)`. The heartbeat read `ws.local_address`, but through a tunnel (or with a key in a TPM or Windows key storage) `ws` is `connector_link.SecureChannel`, which has no such attribute: the WebSocket is its `.link`. Also new: when the socket address is IPv6 (Cloudflare over IPv6) or outside `MANAGEMENT_CIDRS`, the source address this computer routes to the site's networks from (a UDP socket that is aimed and never used), looked up at most once a minute. `CONNECTOR_LAN_ADDRESS` still wins.
- API and data — none. Migrations: none.
- Checks — `test_connector_lan.py` (6), with `test_connectors test_connector_updates test_outer_build test_outer_update test_tunnel test_e2e_setup test_site_install test_agent_hardening` and the real Linux service install (124 pass). Not run: a real Cloudflare Tunnel; sam's connector showed the fault and took the `CONNECTOR_LAN_ADDRESS` workaround.
- Watch — The hub still keeps an address only when it is inside the site's networks (`connector_address.record`).

## 2026-12-24 · Claude · A Docker connector on Linux tells Stratum its address

- Branch `claude/docker-lan-address` · base `d5f64cf` (main) · tip is the commit adding this entry. Only `install-site.sh`, its tests and docs: nothing in `outer_build.inputs()`, so no version, build or signature.
- Fix — A site connector installed in Docker on Linux now reports its computer's address on the site network. Before, Stratum had no address for it, so adding a DHCP/DNS agent ended in "No site connector to pair through" and switch setup had nowhere to aim syslog. Run `sudo stratum-site update` once on such a connector.
- How — The container's socket to the hub has Docker's bridge address, which `connector_address.record` drops because it is outside the site's networks. `install-site.sh` (Docker mode) now stores `CONNECTOR_LAN_ADDRESS` in `.env`: the source address of `ip -4 route get` towards the hub. `LAN_ADDRESS_FROM=route` marks it as found, so a later run follows a new address; `STRATUM_LAN_ADDRESS=...` sets one by hand (`LAN_ADDRESS_FROM=hand`), and an address already in `.env` without a mark stays.
- API and data — none. Migrations: none.
- Checks — `pytest test_site_install.py test_receiver_ports.py test_site_updater.py test_radius_auth.py test_outer_build.py` (132 pass), with a stand-in `ip`. `ip -4 route get` read on Ubuntu 24.04. Not run: a real Docker host.
- Watch — The address is found when the installer runs, not while the connector runs: a computer whose address changes needs `sudo stratum-site update` (give site computers a fixed address). The hub still keeps the address only when it is inside the site's networks. `site-firewall.sh` opens UDP only: a Linux service behind an active ufw or firewalld does not get TCP 6516 (agents) or 6514 (syslog over TLS) opened. Docker publishes past ufw, so only the Linux service is affected. That file is signed, so the fix belongs to the self-update work.
- Next — Open TCP 6516 and 6514 from the site's networks in `site-firewall.sh` (needs a signature).

## 2026-12-24 · Claude · The Linux service updates itself

- Branch `claude/linux-service-updates` · base `2c37685` (`claude/linux-install-overhaul`) · tip is the commit adding this entry. sam signed the Linux package (2026.12.24.3) and approved the merge. The Windows and Docker installs are unchanged and stay signed.
- Feature — A connector installed as a Linux service updates its Python, packages and service file by itself with Stratum, and goes back by itself when the new version does not connect.
- Feature — `sudo stratum-site auto-update off` stops the automatic updates of the install on one computer, for the Linux service and for Docker.
- How — `outer_linux.py` adds the kind `native` to `outer_update.py`, with its own `VERSION`, so no other outer install changes. `site-service.sh` builds the Python (`runtime/NUMBER`, `venv` is a link to the one in use), writes `service.env` and the unit from `.env` (moved out of `install-site.sh`, which calls it), and is the updater: the steps of `site-update.sh` with systemd instead of Docker. `outer_build.py build native` makes `stratum-outer-linux.tar.gz`.
- API and data — `outer.kind` may be `native`; `OUTER_STATUS` in `service.env` says where the updater writes; `SERVICE_TPM_GROUP` in `.env`.
- Migrations: none.
- Checks — `tests/site_service_lab.py --timer` in an Ubuntu 24.04 container with real systemd, uv and Python: wrong signature, wrong package hash, a version that does not start, one that stops at once, one that never connects, a rejected one, an outage, a power cut twice, a server rollback, and an update started by the timer. The real `linux.sh` against a test hub with systemd: paired, connected, was offered a newer signed install, took it, then `stratum-site update`, `auto-update off` and `uninstall`. The real `docker.sh` on a real Docker: installed, paired, connected, updated, uninstalled. Not run: arm64, a TPM, Debian or Fedora, a real reboot during an update.
- Watch — The updater removes `hub-contact` before it starts a new version: a last touch by the old one in the same second counted for the new one. `site-update.sh` (Docker) has the same narrow gap: `heard >= began` in the same second.
- Next — Close the same gap in `site-update.sh` with the next Docker version.

## 2026-12-24 · Claude · One-line Linux installs: a system service or Docker

- Branch `claude/linux-install-overhaul` · base `7765645` (main) · tip is the commit adding this entry. Nothing in `outer_build.inputs()` changed: no new version, build or signature is needed.
- Feature — A site connector installs on Linux with one line, in one of two ways: as a system service with no Docker, or in Docker. Sites > Connectors shows both lines. Each installs everything it needs and asks for the setup code.
- Feature — The Linux install shows six numbered steps, says in one sentence what to do when a step fails, and writes everything it does to `/var/log/stratum-site-install.log`. The setup code is never in that log.
- Feature — The new `stratum-site` command on a site computer shows whether the connector is running and connected, follows its log, checks the connection to Stratum (`stratum-site doctor`), updates it and uninstalls it.
- How — `install-site.sh` is rewritten around two modes. `docker` is the install as before (same `.env`, compose file, updater, pinned image). `linux` downloads uv 0.14.0 (SHA-256 pinned in the script), installs Python 3.12 and `requirements-connector.lock` with `--require-hashes` into `/opt/stratum-site/venv`, makes the system user `stratum-site`, pairs as that user and writes `service.env` and a hardened systemd unit (`CAP_NET_BIND_SERVICE` only; `CAP_NET_RAW` with packet capture or where pings need it). It reports `CONNECTOR_KIND=native`. The mode comes from `--linux`/`--docker`, `STRATUM_SITE_MODE`, or the copy the hub serves; `SITE_MODE` in `.env` keeps it, and an install without it is Docker. The whole script runs inside `main`, so a cut download runs nothing. `say` prints and logs, `line` writes files and is never logged, `quiet` sends a program's output to the log. The `stratum-site` command is written by the script from a heredoc.
- API and data — `GET /stratum/site/linux.sh` and `/docker.sh`: `install.sh` with `@MODE@` filled in, served without a code like `install.sh`. `POST /connectors` `install`: `simple` is now the Linux service line, `docker` the Docker line (tunnel mode), `service` the one-line command with the code for a Linux service (also per name in `apps`). The console calls runtime `native` "Linux service" (it was "Python").
- Migrations: none.
- Checks — The connector, install, updater, tunnel and release-note test files (18 files, 251 pass, 16 skip as on main), with new stub tests for both modes, a piped run, the log, the `stratum-site` command and each refusal. `STRATUM_TEST_REAL_INSTALL=1 pytest test_linux_service_install.py` as root on Ubuntu 24.04: the real `linux.sh` against a hub on loopback downloaded uv and Python, paired, the connector connected as the service's user with the service's settings, an update ran without a code, `systemd-analyze verify` accepted the unit, and uninstall removed everything. The dialog was checked in Chromium. Not run: systemd actually starting the service (no systemd in the container), a real Docker daemon with the new script, Debian, Fedora, a Raspberry Pi, a TPM with the Linux service.
- Watch — `site-firewall.sh` reads the site's networks from a Docker volume; for a Linux service `install.sh` copies them from the state folder into `.env` on each run, so new site networks reach the firewall only with `stratum-site update`. The piped line trusts the hub's public certificate (tunnel mode); a hub with its own certificates offers only the pinned commands with the code. uv and Python come from github.com; a site that blocks it must use Docker. Tests that run the script must set `STRATUM_SITE_LOG` and `STRATUM_SITE_HELPER` (`site_script` does), or they write to `/var/log` and `/usr/local/bin`.
- Next — Run both lines on real hosts (Ubuntu, Debian, Fedora, Raspberry Pi) and watch `systemctl status stratum-site`. Consider installer self-updates for the Linux service in `outer_release`.

## 2026-12-24 · Claude · Agent installs that update themselves

- Branch `claude/outer-self-update` · base `8072e80` (main) · tip is the commit adding this entry. Includes `claude/simple-agent-install`. sam approved the push to main and signed both outer installs (2026.12.24.1).
- Feature — The Windows app, the Docker image and the Linux install of a site update themselves with Stratum, and go back by themselves when the new version does not connect. Each site connector needs its installer run once more; pairings stay.
- Feature — Every agent shows the Stratum version it runs, also in the Windows tray icon, its settings and Installed apps.
- Feature — The Linux install checks for everything it uses and installs what is missing: curl, tar, the tools that find busy ports and keep updates apart, Docker and Docker Compose. It works with apt, dnf, yum and zypper.
- Feature — Installing a site connector is three steps: copy the setup code, download the installer on the site computer, and paste the code when it asks. On Linux that is one short command, and the code is no longer part of it.
- Feature — The Windows setup opens on a single page that asks for the setup code. The code names your Stratum server, so there is no address to type.
- Fix — DHCP/DNS agents at a site set to manual updates wait for Update, like its connectors.
- How — `outer_update.py` checks two signatures (owner's ECDSA P-256 over the manifest in `PUBLISHERS`, hub's Ed25519 over manifest and time), `Courier` downloads without extra rights. `outer_release.py` decides who goes when: agents' code first, one computer in the installation first, then one per site, standby before active. `windows/site_updater.py`: service `StratumUpdater` (SYSTEM) and a runner copied out of the app, with a journal for power cuts. `site-update.sh` (root systemd timer or cron) and `site-update.ps1` (scheduled task, Docker Desktop) build the new image beside the running one. `outer_build.py` builds, signs (`windows/publisher_key.py`, Windows CNG) and checks; `outer_version.py` names the version.
- API and data — `message["outer"]` and `jobs["outer"]` between connector and hub, hello `outer:<sha>:<offset>`; DHCP/DNS agents: messages `outer` and `outer-file`. `GET /connectors` and `GET /dhcp-servers` gain the state `installer` and `update_note`. The connector touches `/state/hub-contact` while the hub answers.
- Migrations: **124** (`outer_*` on `site_connectors` and `dhcp_servers`).
- Checks — Full suite on SQLite in three parts: 2,735 on the merge with main, all passing with the signed files. PostgreSQL: `test_outer_update test_connector_updates test_agent_hardening`. `tests/site_update_lab.py` with `sh` and PowerShell 7 on real Docker (Linux). On SAM-DT (Windows 11): `windows/verify_update.py` for the connector and for the DHCP/DNS agent: first install over 0.10.1, self-update, a version that does not work and the way back, a forged offer, a kill in the middle of an install. gitleaks 8.30.0 over every branch's history, the Docker package and all 19 installers: only test values. Not run: a real Docker Desktop, a real restart during an update, a real DHCP or DNS server.
- Watch — `Dockerfile.connector` pins the Python image and installs from `requirements-connector.lock`; change both together with `requirements-connector.txt`. A change to any file in `outer_build.inputs()` needs a new version in `outer_version.py` (the release it ships in), a build and sam's signature. Build the MSIs in an environment with only `windows/requirements-build.txt` (`outer_build.py` refuses a build twice the size). A connector must keep saying "connected" while an update waits: the updater replaces only an install that works.
- Next — Roll out: server upgrade, then each site connector's installer once (docs/connectors.md). Watch the first computer before the others follow.

## 2026-12-23 · Claude · The Linux install adds every tool it needs

- Branch `claude/simple-agent-install` · base `3e34704` (`claude/outer-self-update`) · tip is the commit adding this entry. Only `install-site.sh`, its tests and docs: nothing in `outer_build.inputs()`.
- Part of the entry above — The Linux install checks for everything it uses and installs what is missing: curl, tar, the tools that find busy ports and keep updates apart, Docker and Docker Compose. It works with apt, dnf, yum and zypper.
- How — `install-site.sh`: `pkg_install` and `package_of` (tool to package per manager), one check before the first download; curl, tar, gzip and sha256sum are required, `ss` and `flock` are asked for but optional as before. Compose and the Docker fallback go through the same function.
- Migrations: none.
- Checks — `pytest test_site_install.py test_receiver_ports.py test_site_updater.py test_radius_auth.py` (114 pass), with stand-in package managers for apt, dnf and zypper. Not run: a real bare Ubuntu, Debian, Fedora or openSUSE machine (no Docker daemon here).
- Watch — The first command still needs `wget` on the site computer (there on Ubuntu, Debian and Raspberry Pi OS; docs give the curl line). dnf, yum and zypper are untested on real machines.

## 2026-12-23 · Claude · Site connector install in three steps

- Branch `claude/simple-agent-install` · base `3e34704` (`claude/outer-self-update`) · tip is the commit adding this entry. Ships with `claude/outer-self-update` as one signed build: `windows/site_setup.py` and `windows/installer.py` changed, so the Windows installers need the rebuild and signature that branch already waits for.
- Part of the entry above — Installing a site connector is three steps: copy the setup code, download the installer on the site computer, and paste the code when it asks. On Linux that is one short command, and the code is no longer part of it.
- Part of the entry above — The Windows setup opens on a single page that asks for the setup code. The code names your Stratum server, so there is no address to type.
- How — `install-site.sh` with no arguments asks for the code on `/dev/tty` (or takes `STRATUM_SETUP_CODE`), before anything is installed; `@HUB@` and `@CA_PIN@` are filled in by `site_install.script`, so the bare code works too. The code reaches curl from a file, not the command line. `site_install.OPEN`: `install.sh` is served without a code (direct hub and tunnel); the bundle and `install.ps1` still need one. `GET /stratum/site/Stratum-Site-Connector-x64.msi` serves the Windows app without a sign-in in tunnel mode.
- API and data — `POST /connectors` `install` gains `simple` (the Linux command) and `msi` (public link), both only in tunnel mode. Wizard pages are `Setup code`, `Connect`, `Finish`; `site_setup.connector_code` fills a copied code in.
- Migrations: none.
- Checks — `pytest test_site_install.py test_tunnel.py test_ports.py test_connectors.py test_connector_setup.py test_hardening.py test_windows_roles.py test_site_updater.py test_outer_update.py`; ruff. The prompt was run in a real terminal with stand-in docker and curl. The console dialog was opened in Chromium. Not run: the Windows wizard (no tkinter here); `windows/verify_tray.py` and the SAM-DT trial cover it. `test_connector_downloads` and `test_outer_build` fail on the base too, until the installers are rebuilt and signed.
- Watch — The one-line commands, `install-site.ps1`, the updater steps and silent `msiexec /qn` over a paired app are unchanged. A hub with only its own certificates (no tunnel) keeps the one-line Linux command, because plain `wget` cannot check its certificate.
- Next — Merge into `claude/outer-self-update`, build in the clean environment, trial on SAM-DT, sam signs.

## 2026-12-24 · Claude · Merge the ports-first Configure page and more switch settings

- Branch `claude/switch-interfaces` (tip `fb65271`) merged into `claude/overnight`. The five entries below have the details. Their public lines are repeated here because one merge is one release.
- Feature — Configure on a switch opens on its ports. Each port shows whether it is up, down, turned off or blocked and why, its VLAN and what is connected to it. Open a port to change its settings, restart it, or turn a blocked port back on.
- Feature — One way in: Configure holds the ports, several ports at once, VLANs, VRFs and the command line, grouped by what they are for.
- Feature — Port settings also work on Juniper Junos, Dell OS10, SONiC and ArubaOS-Switch: description, on or off, access or trunk and the VLANs.
- Feature — A port's MTU can be set from its settings on Cisco IOS XE, Nexus, Juniper, Dell OS10 and SONiC.
- Feature — The port view on the Configure page shows port security with its lock, sticky lock and allowed addresses.
- Feature — Port-channels can be added, changed and removed on Juniper and Dell OS10 switches from the Configure page.
- Feature — Spanning tree and IPv4 access lists can be set on Dell OS10 switches from the Configure page.
- Fix — A new port-channel on SONiC and ArubaOS-Switch no longer starts with "all" VLANs in its form, which those switches do not take.
- Fix — The name of a port that joins a port-channel is checked as a port name on Junos, OS10, SONiC, ArubaOS-Switch and Cisco Business.
- Migrations: none.
- Watch — `drivers.py` changes, so site connectors need this release. No real switch was used.

## 2026-12-24 · Claude · Spanning tree and access lists on Dell OS10

- Branch `claude/switch-interfaces` · base `27f4b8a` (main) · tip is the commit adding this entry. Local until sam asks for the push.
- Feature — Spanning tree mode and priorities can be set on Dell OS10 switches from the Configure page.
- Feature — IPv4 access lists can be added, changed, removed and put on a VLAN's interface on Dell OS10 switches.
- How — `drivers._os10_stp` and `_os10_stp_lines` (`STP_MODES["os10"]`; `rstp` joined `STP_WHOLE`); access lists reuse `_acl_lines` with `seq` before each number, and `_cli_lines` writes `ip access-group` on an interface. `SWITCH_GAPS["os10"]["acls"]` names the rule fields OS10 is not given (`established`, `log`), which `_other_ok` enforces and the form hides. `_item_ok` asks `SWITCH_TOPICS` whether a platform has access lists, where it asked `STP_MODES`. `switch_config._stp_item` reports the default priority for a per-VLAN mode on OS10.
- API and data — `switch-config` topics `stp` and `acls` on `os10`.
- Migrations: none.
- Checks — Full suite on SQLite at the commit before this one: 2,557 passed, 39 skipped, 1 failed (`test_radius_auth.py::test_alerts`, which passes alone with and without these changes). At this commit `test_port_vendors.py`, `test_switch_vendors.py`, `test_switch_config.py`, `test_registry.py`: 96 passed. `ruff`, `node --check`. In Chrome the spanning tree mode of a simulated OS10 switch was changed and the access list form opened. Sources: the templates of Dell's `dellemc.os10` roles `os10_xstp` and `os10_acl`, Dell KB 000317735. Not run: PostgreSQL, image build, `tests/browser.cjs`, any real switch.
- Next — The same two topics on Junos, SONiC, ArubaOS-Switch and Cisco Business; port-channels on SONiC, ArubaOS-Switch and Cisco Business.
- Watch — OS10 has no undo. Whether OS10 prints `spanning-tree mode rapid-pvst` when it is the default was not confirmed; both ways read the same. Whether it takes `spanning-tree mst 0 priority` outside MST mode was not confirmed, so Stratum only writes it in MST mode.

## 2026-12-24 · Claude · Port-channels on Juniper

- Branch `claude/switch-interfaces` · base `27f4b8a` (main) · tip is the commit adding this entry. Local until sam asks for the push. Holds the merge of `claude/change-impact-tab` (`7e9aee7`, unchanged).
- Feature — Port-channels can be added, changed and removed on Juniper switches from the Configure page, with or without LACP.
- Fix — A new port-channel on Dell OS10, SONiC and ArubaOS-Switch no longer starts with "all" VLANs in its form, which those switches do not take.
- How — `drivers._junos_lags` (aeN, members by `ether-options 802.3ad`, LACP from `aggregated-ether-options`), `_junos_lag_lines`, and `switch_room`, which puts `set chassis aggregated-devices ethernet device-count` first when a new aeN needs room; the count is in the state as `lag_count` (`switch_config.State.lag_count`, left out when None). `LAG_FIRST` lets Junos start at 0; `LagForm.id` takes 0 and `_lag_item` checks the range for the platform. `aeN` is a port name on Junos. Restart port in `switchsetup.js` uses `impact.tabs`.
- API and data — `switch-config` topic `lags` on `junos`; `lag_count` in its settings.
- Migrations: none.
- Checks — `test_port_vendors.py`, `test_switch_vendors.py`, `test_switch_config.py`, `test_registry.py`, `test_impact_scope.py`: 111 passed. `ruff`, `node --check`. In Chrome a port-channel was added on a simulated OS10 and a simulated Junos switch, with the Change impact tab in the review. Sources: Juniper "Configuring Aggregated Ethernet Links (CLI Procedure)" and "Configuring Aggregated Ethernet LACP". Not run: the full suite, any real switch.
- Next — Port-channels on SONiC (names such as PortChannel0001 do not fit a number) and ArubaOS-Switch (trunk groups); Cisco Business once a Cisco page shows `no channel-group`. Spanning tree and access lists on the SSH platforms.
- Watch — `delete interfaces <port> unit 0` for a joining member is common practice, not from a fetched Juniper page; Junos checks the whole candidate at commit and every change is committed with a timer. Only ports that have a line in the configuration can be chosen as members.

## 2026-12-24 · Claude · Port-channels on Dell OS10

- Branch `claude/switch-interfaces` · base `27f4b8a` (main) · tip is the commit adding this entry. Local until sam asks for the push.
- Feature — Port-channels can be added, changed and removed on Dell OS10 switches from the Configure page.
- Fix — The name of a port that joins a port-channel is checked as a port name on Junos, OS10, SONiC, ArubaOS-Switch and Cisco Business.
- How — `drivers._os10_lags` reads port-channels and ports from the running configuration, `_os10_lag_lines` writes them, `LAG_MAX["os10"]`, topic `lags` for `os10`. `_other_ok` checks member names with `port_name`, because `_other_kind` calls every unknown name a port (no platform there had `lags` before, so nothing was exposed). `switch_config._lag_item` settles the VLANs as `other_settled` reports them. `port-channelN` is a port name on OS10. OS10 takes `no mtu`, so it joined `MTU_DEFAULT`.
- API and data — `switch-config` topic `lags` on `os10`.
- Migrations: none.
- Checks — `test_port_vendors.py`, `test_switch_vendors.py`, `test_switch_config.py`, `test_registry.py`: 91 passed. `ruff`. Source: the templates of Dell's `dellemc.os10` Ansible roles `os10_lag` and `os10_interface`, and Dell KB 000204226. Not run: the full suite, the browser, any real switch.
- Next — Port-channels on Junos (device-count, `ether-options 802.3ad`, `aggregated-ether-options lacp`), SONiC and ArubaOS-Switch; spanning tree and access lists there.
- Watch — OS10 has no undo: a refusal in the middle ends as "partly applied" with the port-channel left without the refused port. Whether OS10 refuses `channel-group` on a port with VLANs of its own was not confirmed. The range 1 to 128 is from memory of the OS10 guide.

## 2026-12-24 · Claude · MTU and port security in the port view

- Branch `claude/switch-interfaces` · base `27f4b8a` (main) · tip is the commit adding this entry. Local until sam asks for the push.
- Feature — A port's MTU can be set from its settings on Cisco IOS XE, Nexus, Juniper, Dell OS10 and SONiC.
- Feature — The port view on the Configure page shows port security with its lock, sticky lock and allowed addresses.
- How — New port field `mtu` (a number or `"default"`): `drivers.PORT_MTU`, `MTU_DEFAULT`, leaf `mtu` of the IOS XE interface, `mtu N` on NX-OS and OS10, `set interfaces X mtu N` on Junos, `config interface mtu` on SONiC. It is in `UNDO_FIELDS` and `port_config.CRITICAL`. `port_config.Read.mtu` defaults to None for a connector older than the field. The port view reuses `portSecurity()` and the `port_security` workflow.
- API and data — `mtu` in the settings of `port-config` (a number from 1280 to 9216, or `"default"` on IOS XE and Junos).
- Migrations: none.
- Checks — `test_port_vendors.py`, `test_port_config.py`, `test_safe_undo.py`, `test_mobile.py`, `test_quarantine.py`: 131 passed. `ruff`, `node --check`. In Chrome the MTU of a simulated Catalyst port was set and the port security step opened from the port view. Sources: the Cisco MTU note for Nexus 9000 (118994), `Cisco-IOS-XE-interfaces.yang` 17.12.1, the Junos `mtu` statement, the SONiC Command Reference, Dell KB 000228459. Not run: the full suite, PostgreSQL, any real switch.
- Next — Port-channels, spanning tree and access lists on the SSH platforms.
- Watch — Whether `show running-config interface X all` on NX-OS prints `mtu 1500` was not confirmed; without it the port reads "Switch default" until a number is set. Junos restarts the interface when the MTU changes.

## 2026-12-24 · Claude · Ports first on the Configure page, and port settings on four more platforms

- Branch `claude/switch-interfaces` · base `27f4b8a` (main) · tip is the commit adding this entry. Local until sam asks for the push.
- Feature — Configure on a switch opens on its ports. Each port shows whether it is up, down, turned off or blocked and why, its VLAN and what is connected to it. Open a port to change its settings, restart it, or turn a blocked port back on.
- Feature — Port settings also work on Juniper Junos, Dell OS10, SONiC and ArubaOS-Switch: description, on or off, access or trunk and the VLANs.
- Feature — One way in: Configure holds the ports, several ports at once, VLANs, VRFs and the command line, grouped by what they are for.
- How — `switchsetup.js` `ports()` and `port()` draw from the last poll and `monitor.forDevice`; the port form of `portconfig.js` is mounted in the page (`open(d, port, {el, close})`, `release()`), and `bounce()` uses the existing `port-bounce` API. In `drivers.py`, "ports of Junos, OS10, SONiC and ArubaOS-Switch": `PORT_OTHERS`, `other_port` (read from the whole configuration through the Configure shells), `other_port_lines`, `other_settled`, `_PortOther`. Junos commits with `commit confirmed 3`, so it joins `UNDO_PLATFORMS`. `_Os10Line` accepts the OS10 interface prompt. `replacement.MATCHED` keeps the replace-a-switch workflow on the platforms it had.
- API and data — No new route. `port-config` answers for four more platforms; `plan` refuses a trunk without listed VLANs there (all only on Junos). Capability `port_config` on `junos`, `os10`, `sonic`, `aoss`.
- Migrations: none.
- Checks — Full suite on SQLite: 2,532 passed, 39 skipped, 1 failed (a password-rotation sentence that took the Junos name from `port_config.ELSEWHERE`); fixed and re-run with the port tests, 86 passed. `ruff`, `node --check`. In Chrome on simulated switches: the port list, a port with its connected devices, a restart, a blocked port turned back on, VRFs in the page, and an access port made a trunk on Junos, OS10, SONiC and ArubaOS-Switch. Not run: PostgreSQL, image build, `tests/browser.cjs`, any real switch.
- Next — MTU and port security in the port view. Port-channels, spanning tree and access lists on the SSH platforms. One port change on a spare real switch of each platform.
- Watch — `drivers.py` changes, so site connectors need this release first. Quarantine and the phone view go through `port_config.support`, so they now offer a port change on these four platforms too. Not confirmed in a vendor page: the Junos `description` and `disable` lines, the ArubaOS-Switch `interface N name` line and the layout of its `interface` blocks, OS10 descriptions with spaces. SONiC has no command for a description, and no port mode before 202311. A trunk's untagged VLAN cannot be removed from the form on these four.

## 2026-12-24 · Claude · Automatic quarantine

- Branch `claude/auto-quarantine` · base `27f4b8a` (main) · tip is the commit adding this entry. Not pushed.
- Feature — Clients to quarantine are listed on top of Monitoring and Alerts: rogue DHCP servers, ARP spoofing, and clients that talk to a known bad address. Why? shows the evidence.
- Feature — The phone app shows them first, explains why, and quarantines or releases a client.
- Feature — Stratum can quarantine the clearest cases by itself. This is off until an administrator turns it on for a site under Security › Quarantine.
- Fix — Alerts about a client that got out of quarantine now show in the phone app.
- Fix — A quarantine that would also cut off access points or other devices behind the port is refused.
- How — `auto_quarantine.find` turns findings of `lan_threats.py` and `threat_feeds.scan` into `quarantine_advice` rows, `follow` ties them to quarantines, `act`, `advance` and `_hold` act alone. `_held_back` and `_unsafe` hold every guard, and an exception counts as a no. Changes go through `quarantine.begin`, which refuses warnings that need a person. `quarantine._borrowed` keeps a spoofer that took the gateway's address from being mistaken for the gateway.
- API and data — `GET /quarantine/advice`, `GET /quarantine/advice/{id}`, `POST .../dismiss`, `POST .../watch`, `POST /quarantine/auto`; `GET /mobile/home` gains `threats`; alert rule `threat`.
- Migrations: **131** (`quarantine_advice`, columns `auto*` of `quarantine_settings`).
- Checks — Full suite on SQLite: 2,544 passed, 39 skipped, 0 failed. PostgreSQL 16: 103 passed (this module, quarantine, phone app, DHCP and ARP). `ruff`, `node --check`. In Chromium at desktop width, 400 px and in the phone app: the lists, Why?, dismissing, turning it on, and quarantining and releasing a client on a simulated NX-OS switch. Not run: image build, `tests/browser.cjs`, any real switch or attack. mypy has no findings in the new module.
- Next — One real case on a spare switch with DHCP snooping, first by hand, then with acting turned on.
- Watch — Stratum cannot always tell its own address on the network (a container, a tunnel). It then refuses to be turned on until Never quarantine has an entry.
- Merge — Also here: the empty Firewall rules page has its icon, and `test_radius_auth.py::test_alerts` no longer fails in the first minute of every ten (its sign-ins were 11 minutes old, just outside the window).

## 2026-12-24 · Claude · A Change impact tab wherever an admin changes a switch

- Branch `claude/change-impact-tab` · base `27f4b8a` (main) · tip is the commit adding this entry.
- Feature — Every dialog that changes a switch has a Change impact tab. It lists the services, networks, ports, downstream devices, access points, phones and clients the change can affect, before you send it.
- Feature — Configure warns when a change takes a gateway, a VLAN or the way out from a network, or when an access list blocks a service in use.
- Feature — Approvals show the impact of firmware rollouts, wizards and Configure changes too.
- How — `impact.py` still works out what is cut off. New `impact_scope.py` adds networks (gateways from the Configure read, routing tables and IP addresses), services (DHCP, DNS, RADIUS, synthetic checks, VPN, controllers, connector, flow records of the last day) and ports, and follows changes that cut no cable. `impact.js` draws the tab: `impact.tabs` for a finished review, `impact.live` for a form.
- API and data — `POST /impact` takes `change` (`topic`, `before`, `after`) and the effect `depends`, and returns `networks`, `services` and `ports`. Items carry a `state`: `lost` or `may`.
- Migrations: none.
- Checks — Full suite on SQLite: 2,524 passed, 39 skipped, 0 failed; after it only a line of CSS and the documentation changed, and `test_app.py` ran again. `test_impact.py` and `test_impact_scope.py` on PostgreSQL 16. `ruff`, `node --check`. In Chrome on a simulated network: restart, one port, several ports, trunk VLANs, VLAN, gateway, route, access list, VRF, rollout, wizard, command plan, approval, phone app and phone width; the rollout, wizard and VRF answers were made up there. A simulated site with 500 switches, 20,000 clients and 240,000 flow records answers in under a second. The vPC tab was not opened in a browser. Not run: image build, `tests/browser.cjs`, any real switch.
- Next — Compare with a real site. Which VLANs phones and access points use; IPv6 networks; networks in a VRF.
- Watch — Nothing here was compared with a real network. `claude/switch-interfaces` also changes `portconfig.js` and `switchsetup.js`. No file of the signed agent builds changes.

## 2026-12-24 · Claude · Firewall rules to clean up

- Branch `claude/firewall-rule-cleanup` · base `27f4b8a` (main) · tip is the commit adding this entry. Local until sam pushes it.
- Feature — Security › Firewall rules lists the FortiGate rules you can clean up, with the reason and what to do: rules nothing uses, rules hidden behind an earlier rule, rules that are too open and rules that are switched off.
- Feature — Stratum remembers when each firewall rule was last used, also on models such as the FortiGate-60F that forget it at every restart.
- Feature — You can keep a rule as it is with a reason. It comes back when the rule changes.
- How — `drivers.FortiRules` reads policies, counters and named objects over the REST API every 30 minutes beside a poll. `firewall_rules.py` compares them and keeps the use. Read only: the page shows the commands to switch a rule off. See docs/firewall-rules.md.
- API and data — `GET /firewall-rules`, `GET /firewall-rules/{device}`, `POST /firewall-rules/{device}/keep`, administrators only. Poll result key `_rules`.
- Migrations: 132 (`firewall_rules`, `firewall_rule_use`, `firewall_rule_keeps`).
- Checks — Full suite on SQLite in four parts: 12 of about 2,600 failed. 11 were one missing attribute, fixed. `test_remote_delivery[offline]` failed once under load and passed on a re-run. All 12 pass now, and the files touched afterwards were run again. The page's storage tests on PostgreSQL. `ruff`, `node --check`, mypy with nothing new. Clicked through in Chrome on simulated firewalls, also at phone width. Not run: image build, `tests/browser.cjs`, any real FortiGate.
- Next — Compare the first list with a real FortiGate, hit counts included.
- Watch — `drivers.py` and `remote_results.py` change, so a site connector needs this release first. The REST API token needs Read on Firewall.

## 2026-12-24 · Claude · Wi-Fi health

- Branch `claude/wifi-health` · base `27f4b8a` (main, release 2026.12.23.50) · tip is the commit adding this entry. Local only until sam pushes in the morning.
- Feature — New page Wireless › Wi-Fi health: which wireless clients have bad Wi-Fi, the most likely cause and what to do, such as weak signal, a crowded channel, slow roaming, lost frames or no IP address.
- Feature — The profile and the signal panel of a wireless client show the same answer, with every reading that was checked and the ones the controller does not report.
- How — `wifi_health.judge` rates one client from the stored access point reports, RF insight and `client_observations` of the last hour. `wireless.quality` adds signal over noise, frames sent again and link speed per client for Catalyst 9800, UniFi and FortiGate, and roaming events carry how long they took. UniFi reads legacy `stat/device` for channel use.
- API and data — `GET /wireless/health`, `GET /devices/{id}/clients/{client}/health`. Optional fields on `Station`, `Event` and `Radio` in `remote_results.py`.
- Migrations: none (133 stays free).
- Checks — Full suite on SQLite: 2,518 passed, 39 skipped, 0 failed. After small wording and layout fixes the 13 test files that cover the change ran again: 209 passed, 2 skipped. The wireless and Wi-Fi health tests also on PostgreSQL. `ruff`, `node --check`, mypy clean for `wifi_health.py` and `wireless.py`. The page, the panels and the phone width in Chromium on the real API with a simulated Catalyst 9800, and in the demo. Not run: image build, `tests/browser.cjs`, any real controller.
- Next — Compare with a real Catalyst 9800, UniFi console and FortiGate.
- Watch — `drivers.py` and `wireless.py` change, so site connectors need this release for the new readings. Until then their clients show fewer. No signed agent build file changes.

## 2026-12-24 · Claude · Site documentation as a PDF

- Branch `claude/site-documentation` · base `27f4b8a` (main) · tip is the commit adding this entry. Not pushed: sam wants tonight's work pushed in the morning.
- Feature — One click makes a PDF of a site with its network diagram, devices, cables, VLANs, IP ranges and port list. Open Site settings and choose Site documentation (PDF), or PDF in the list of sites.
- Feature — The document is made for sharing: passwords, SNMP secrets, keys, notes and client names are left out.
- Fix — The buttons in the list of sites no longer overlap on narrower screens.
- How — `site_documentation.gather` reads named fields only: `impact.Network` for the cables, the last good poll (`replacement.last_good`), VLAN names and port VLANs from the newest backup, `ipam.overview`. Typed text goes through `Cleaner` (words such as password, and every device, console, SNMP and RADIUS secret kept for the organization). `documentation_layout.draw` lays the diagram out, or uses the saved places. `pdf.Document.add_page` takes a page size.
- API and data — `GET /documentation?site=&timezone=` for administrators of the site, audited as `export site documentation`. Nothing is stored.
- Migrations: none.
- Checks — Full suite on SQLite: 2,516 passed, 39 skipped, 0 failed; afterwards only the button row in `style.css` and docs changed. `test_site_documentation.py` and `test_reports.py` also on PostgreSQL 16. `ruff`, `node --check`, mypy finds nothing in the new files. Clicked in Chromium with simulated sites of 2, 15 and 283 devices (the largest takes about 2 s), desktop and phone width. Not run: image build, `tests/browser.cjs`, a real site.
- Next — Compare one document with a real site: cables, trunk VLANs and access points.
- Watch — A secret in a port description that Stratum does not know and no word marks looks like any other text. No signed agent file changed.

## 2026-12-24 · Claude · Network change timeline

- Branch `claude/change-timeline` · base `27f4b8a` (main) · tip is the commit adding this entry. Local until sam pushes it.
- Feature — Overview › Timeline shows every configuration change, restart, outage, fault and alert at a site in one list. Filter it by kind, period or device, or go back to a moment in the past.
- Feature — Each outage, fault and restart on the timeline shows what changed in the hour before, changes on the same device first.
- Feature — Every issue in Monitoring has a link to what changed before it.
- How — `timeline.py` reads the audit log, configuration versions, syslog, firewall logs, issues, internet outages and alerts where they are kept; only restarts are new rows (`timeline.restarted` from `poll.py`, and once from the system log by `timeline.fill`). A request and its result are one entry, an alert about a listed issue is left out, and four or more of the same within five minutes fold into one.
- API and data — `GET /timeline?site=&device=&kinds=&hours=&until=&before=`. Changes made in Stratum, configuration versions, alerts, and the message and account of changes reported by devices are for administrators only.
- Migrations: **134** (`device_restarts`, and time indexes on `issues` and `alert_events`).
- Checks — Full suite on SQLite: 2,520 passed, 39 skipped, 0 failed; after the last label and style change the affected tests again. `test_timeline.py` also on PostgreSQL 16. `ruff`, `mypy` on `timeline.py`, `node --check`. The page clicked through in Chrome with made-up events as administrator and read-only user and at phone width. Not run: the full suite on PostgreSQL, image build, `tests/browser.cjs`, any real switch.
- Next — Read one real day at a site with syslog and backups on, and compare the restart times with the switches.
- Watch — A new audit action that changes the network has to be added to `OTHER` in `timeline.py`, or the timeline does not show it.

## 2026-12-23 · Claude · Power outages: ODIN itself, and the county's utilities

- Branch `claude/power-outages` (local, not pushed: sam asked for no push before the morning of 2026-12-24) · base `27f4b8a` (main) · tip is the commit adding this entry.
- Feature — Outages names the electric utilities that serve the site's county and says whether each one's reports arrive. For Consumers Energy, DTE and Great Lakes Energy it also has the phone number and a link to the outage map.
- Fix — Power outages are read from the national feed (ODIN) itself, with its public copy as the fallback, so they return as soon as either one publishes again.
- How — `outages.power` asks `odin.ornl.gov/odi` (`power_direct`), then the open data portal (`power_copy`), and keeps the newer. The copy is not downloaded while it is old. `utilities.json.gz` (EIA form 861 for 2025, through PUDL) lists utilities by county; `utility_data.py` rebuilds it and holds the map links.
- API and data — In `GET /outages`, the chosen site gains `utilities` (`name`, `page`, `phone`, `state`, `outages`, `received`). In `power`, `incidents` can be null and `utilities` lists who reported. New setting `STRATUM_ODIN_API_URL`. The server now also contacts `odin.ornl.gov`.
- Migrations: none.
- Checks — Full suite on SQLite: 2,510 passed, 39 skipped, 1 failed (`test_radius_auth.py::test_alerts`, which passed alone, here and on main, and touches nothing here). After that only the utility names in `power_direct` changed, and `test_outages.py` passed again on SQLite and PostgreSQL. `power_direct` read an answer ODIN gave on 2026-11-13 (214 counties, 39,663 customers). The page in Chromium with the real sources and with simulated reports, wide and at 390 px. Not run: image build, ODIN live.
- Watch — ODIN answers 404 at every address and its copy stopped on 2026-12-08, so no power figures show until it is back. Consumers Energy reports to ODIN, but its terms forbid programs on its own website: do not read its map. Map links for other utilities are still to be added in `utility_data.PAGES`.

## 2026-12-24 · Claude · Configure Juniper, Dell, SONiC, ArubaOS-Switch and Cisco Business switches

- Branch `claude/switch-gui-vendors` · base `claude/switch-gui-config` · tip is the commit adding this entry.
- Feature — Configure also works on Juniper Junos, Dell OS10, SONiC, ArubaOS-Switch and Cisco Business 250 and 350 switches, for VLANs, IP interfaces and static routes.
- Feature — A Juniper switch takes a change back by itself when it cuts Stratum off. For switches that cannot, the review says so first.
- How — `drivers.SWITCH_GAPS` and `SWITCH_KINDS` say what a platform leaves out, for the driver, the checks and the forms alike. `_other_state` and `_other_lines` read and write; `_JunosShell`, `_Os10Shell`, `_BusinessLines`, `_ArubaLines` and `_SonicShell` are the connections. OS10 and SONiC save from the same shell (`switch_save`).
- API and data — `GET /devices/{id}/switch-config` gains `gaps` and `kinds` and loses `route_names`. Capability `switch_config` on five more platforms.
- Migrations: none.
- Checks — Full suite on SQLite: 2,506 passed, 39 skipped, 0 failed. `ruff`, `node --check`. In Chrome a VLAN, an IP interface and a route were added on a simulated switch of each of the five platforms. Not run: PostgreSQL, image build, `tests/browser.cjs`, any real switch.
- Next — One change of each kind on a spare real switch of each platform. Port-channels, spanning tree and access lists there.
- Watch — `drivers.py` changes, so site connectors need this release first. The lines were written from vendor documentation and never ran on a real switch.

## 2026-12-24 · Claude · Configure a switch from the console

- Branch `claude/switch-gui-config` · base `dd58377` (main) · tip is the commit adding this entry.
- Feature — Administrators can configure a switch without a command line. Open a switch and choose Configure for VLANs, IP interfaces, static routes, port-channels, spanning tree, access lists and VRFs. Works on Cisco IOS XE, IOS, Nexus, Arista EOS and HPE Aruba CX.
- Feature — Every change shows a plain review first, and the switch undoes a change that cuts Stratum off.
- Fix — The command line console signs in by itself on Cisco Business switches that ask for the login after connecting.
- How — `switch_config.py` turns a form into one whole item and a digest of the plan; `drivers.switch_job` reads the item again, holds the undo, sends, reads back and restores. It rides on `port_jobs` with the port name `(Switch)`. `drivers._ShellLogin` answers the in-shell login once, only as the first output of a session.
- API and data — `GET` and `POST /devices/{id}/switch-config`, `POST .../read`, `POST .../trust`. Approval kind `switch`. Capability `switch_config`.
- Migrations: none.
- Checks — Full suite on SQLite: 2,479 passed, 39 skipped, 2 failed (the build context list and the generated capability table); both fixed and re-run, as were the console, port, VRF, approval and deployment tests after the console fix. `ruff`, `node --check`. The page clicked through in Chrome on a simulated IOS XE switch, opened on simulated NX-OS and AOS-CX and at phone width; the console opened and used in Chrome against 11 simulated SSH servers, one per switch platform. Not run: PostgreSQL, mypy, image build, `tests/browser.cjs`, any real switch.
- Next — The other platforms on the Configure page. One change of each kind on a spare real switch per platform.
- Watch — `drivers.py` changes, so site connectors need this release before they can configure a switch or sign in to such a Cisco Business console.

## 2026-12-24 · Claude · Firewall logs by type

- Branch `claude/firewall-log-tabs` · base `8072e80` (main) with `claude/gui-polish-themes` merged in · tip is the commit adding this entry. Handed to the thread that merges tonight's features.
- Feature — Security › Firewall logs is split by type: Overview, Traffic log, Security events, VPN, Admin and system, DNS and DHCP.
- Feature — The traffic log can be searched by address, host name, port, application or firewall rule, and shows allowed and blocked connections.
- Feature — Security events show the threat, its severity, where it came from, the rule and whether the firewall blocked it.
- Feature — Firewall sign-ins and configuration changes have their own tab, with who made them and from where.
- Fix — FortiGate high availability, routing, user and system messages were dropped. They are kept now.
- How — `firewall_logs._event` gives every event a type, severity, name, addresses, rule, action and account; `_forti_threat` and `_forti_event` read FortiGate, `_paloalto` also SYSTEM and CONFIG. Same threats in one batch fold into `hits`. `quiet` lines (perf-stats, tunnel-stats) are not stored. `cfgattr` values are never kept.
- API and data — `GET /firewalls/traffic`, `GET /firewalls/events/{security|vpn|admin}` (filters, `offset` and `until` for the next page, `require_clients`); `GET /firewalls/summary` gains `rules` and `security`, and monitor-only access no longer gets `events` from it. `firewall_flows` gains `rule` and `app` (the last seen), not part of its key.
- Migrations: **129** (`firewall_events` detail columns and an index, `firewall_flows.rule` and `app`).
- Checks — Full suite on SQLite after merging main at `e39a793`: 2,451 passed, 39 skipped, 0 failed. `test_lan_threats.py` now names the columns of its `firewall_flows` insert. The firewall log tests that use the database also on PostgreSQL. `ruff`, `node --check`, every tab in Chromium with sample FortiGate lines at desktop and phone width, and searches over 400,000 connections (about 2 s). Not run: image build, `tests/browser.cjs`, a real firewall.
- Next — Compare each tab with sam's FortiGate-60F: every sample line here is written from the documented field names.
- Watch — Events stored before this release have no type or severity and show as Information. Another make's IPS lines (WatchGuard, SonicWall, Check Point, SRX) still show as plain text.

## 2026-12-24 · Claude · Replace a failed switch from its backup

- Branch `claude/replace-switch` · base `8072e80` (main) · tip is the commit adding this entry, plus a merge of main.
- Feature — Replacing a failed switch now puts its VLANs and port settings back from the last backup, one port at a time with a check after each. Open the switch and choose Replace.
- Feature — After a replacement, Stratum lists every link that is missing, slower than before or connected to something else, until all are back.
- Fix — Replacing a switch that no longer answers keeps its port descriptions and serial number.
- Fix — Config backups of Cisco IOS XE switches now keep trunk and PortFast settings that were left out.
- How — `offboard.replace` calls `replacement.capture` (ports and VLANs from the backup, links from the last good poll); `poll.schedule_worker` drives `replacement.advance`, which queues normal `port_config` jobs plus one of the new kind `vlans`. `config_reader.flatten` keeps empty containers as `path = {}`; `backups.same` does not count that as a change.
- API and data — `GET /devices/{id}/replacement` and `/rest`, `POST .../start`, `/pause`, `/finish`. Approval kind `replace`.
- Migrations: **126** (`replacements`).
- Checks — full suite on SQLite with PR 55 and PR 56 merged in: 2,254 passed, 39 skipped, 0 failed; `test_replacement.py` (18) also on PostgreSQL; ruff, mypy on `replacement.py`, `node --check`; clicked through in Chrome with a simulated 48-port Nexus, desktop and phone width. Not run: image build, a real switch.
- Watch — `drivers.py` and `config_reader.py` change, so connectors need this release before they can create VLANs. The `show`/`hold` refactor in `drivers.py` is the one from PR 55.
- Next — Replace a lab switch of each platform.

## 2026-12-24 · Claude · Safe undo for risky changes

- Branch `claude/safe-undo` · base `8072e80` (main), main merged in afterwards · tip is the newest commit on the branch. sam's approval to merge is with the thread that merges tonight's features.
- Feature — A port change that cuts Stratum off from a switch is put back by the switch itself, within about 4 minutes. Works on Cisco IOS XE 17.6 and later, IOS, Nexus, Arista EOS and HPE Aruba CX.
- Feature — Apply to switch does the same for whole plans on Cisco IOS, IOS XE and Nexus, and saves to startup only after the switch still answered.
- Feature — When a switch cannot hold an undo, a risky change is not sent until you choose Apply without automatic undo.
- Fix — A port change whose answer got lost is followed up: Stratum reads the port again and shows what became of it.
- API and data — Port jobs carry `undo` (`must`, `try`, `skip`; absent is the old path) and may go back to `state='queued', code='undoing'` with `requested` in the future, as kind `check` in `job`. `next_job` takes only `requested<=now` and holds apply jobs while a save to startup is being sent; saves and backups wait for an open undo. New outcome codes `no_undo`, `undoing`, `undone`. `POST /devices/{id}/port-config` takes `without_undo`; the plan returns `undo` and `undo_note`. Outcomes may carry `undo` (`armed`, `none`), kept in the audit detail as `undo_on_switch`. `drivers.port_job` and `port_run` take `alive=`; the connector confirms only after an exchange with the hub that began after the change (`connector.in_contact`).
- Migrations — none.
- Checks — On this branch with `claude/vrf-management` (46f2fe0) and `claude/change-impact` (1d0048c) merged in: full suite on SQLite 2,264 passed, 39 skipped, none failed. On PostgreSQL 16: safe undo, port configuration, quarantine, VRFs, saves, backups, what-if and approvals, 169 passed. `tests/safe_undo.cjs` (new: Apply to switch and the port dialog in Chrome against simulated switches), `tests/switch_face.cjs`, `node --check` on every script, ruff (one finding, in test_mail.py, as on main), mypy finds nothing new in drivers.py and connector.py. Not run: `tests/browser.cjs` (known to stop early on main), image build, real switches.
- Next — Try it on one spare switch per platform (docs/safe-undo.md, Limits).
- Watch — AOS-CX reverts the whole configuration, the others only the port or the plan. Names on the switch: `STRATUM-UNDO` (ports), `STRATUM-PLAN` (Apply to switch). Port job kinds without an `undo` key get no undo.

## 2026-12-23 · Claude · Rotate switch passwords

- Branch `claude/rotate-credentials` · base `8072e80` (main) · with `claude/vrf-management` and `claude/change-impact` merged in. Handed to the thread that merges this night's features for sam.
- Feature — New page Configuration › Switch passwords: change the password Stratum signs in with on many switches at once, with one password or a random one for each switch.
- Feature — Each switch must accept the new password in a new session before the old one is given up. If it does not, the old one is put back and the other switches wait for you.
- Feature — Change a site's SNMP user on its switches the same way. Traps with the old and the new secrets are accepted until every switch has changed.
- How — `credential_rotation.py` (rotations, one switch first, then five; worker in `poll.py` every 3 s) and `drivers.login_job` (a temporary account on IOS XE, NX-OS and Aruba CX, a commit timer on EOS, the open session on IOS). Jobs are `port_jobs` rows with the port `(Login)`; secrets are added when a job is claimed and never stored in it. A lost answer becomes `unsure` and a `check` job finds out which password works. Guide: docs/credential-rotation.md.
- API and data — `GET /credentials`, `POST /credentials/logins`, `/credentials/snmp`, `/credentials/{id}/step`, `/credentials/{id}/show` (administrators, inside their sites; each look is audited). New device write switch `logins` (off), approvals kind `rotation`. `PUT` of a device's login and a new site SNMP user answer 409 while a rotation has them open. A connector's SNMP settings gain `next`, the pair being introduced; older connectors ignore it.
- Migrations — **128** (`credential_rotations`, `credential_items`, `snmp_credentials.pending`). 124 to 127 are for sibling branches.
- Checks — Full suite on SQLite in four parts with the VRF branch merged in; again after the what-if merge: rotation, app, approvals, impact, handoff and release tests. `test_credential_rotation.py` (59, simulated switches that refuse wrong passwords) on SQLite and PostgreSQL 16. Ruff on the changed files, no new mypy findings, `node --check`. The page in Chromium against a real server with simulated Nexus switches, wide and at 390 px. Not run: image build, `tests/browser.cjs`, a real connector, any real switch.
- Next — Change the password of one spare switch of each platform, above all IOS and Aruba CX.
- Watch — `claude/safe-undo` also changes `port_config.next_job` and `drivers.port_run`; login jobs have no `undo` key and get no automatic undo. Switch setup during an open SNMP rotation hands out the old secrets.

## 2026-12-23 · Claude · Console polish and six more themes

- Branch `claude/gui-polish-themes` · base `8072e80` (main) · tip is the commit adding this entry. Waits for sam's approval to merge.
- Feature — Six more themes: Graphite, Lagoon, Rosewood and Twilight (dark), Stratum light and Paper (light). The Appearance picker groups all nineteen under Dark, Light and Automatic.
- Feature — The search box (Ctrl+K) lists pages in menu order with their menu icon and section, starts with the pages you opened last, and finds a page by its menu name as well as its title.
- Feature — Firewall logs opens with one explanation and one Add firewall button until a firewall exists, instead of four empty tabs.
- Feature — The sidebar shows your name and Log out on one row, which leaves more room for the menu.
- Fix — Wide tables on Wireless, Firewall logs, History, Syslog, Authentication and other pages scroll inside their own box on a phone, instead of the whole page moving sideways.
- Fix — Firmware inventory rows read as a name, a release and a state, and say "1 device" for one device.
- Fix — CVEs and patching offers Refresh now once under Next steps, not after every step.
- Fix — Expandable rows on operations pages use one arrow style, and the six Wireless overview tiles no longer leave one alone on a second row.
- How — Themes are `dark` and `light` in `appearance.js` and blocks in `appearance.css`; a light theme must also join the `:is(...)` list of light themes, a dark one the `.object-icon` list. `ember` (Stratum light) fills with `--orange` and writes with `--accent`. All polish CSS is at the end of `appearance.css`, not `style.css`. `demoOnly(heading,text)` in `app.js` is the one empty state for pages the offline demo cannot show. `matches()` builds pages from the sidebar buttons; `stratum.recent` in localStorage holds the last five pages.
- API and data — none. No class, id or colour variable was renamed and the menu is unchanged.
- Migrations: none.
- Checks — `node --check` on every script; `test_deploy.py`, `test_release_notes.py`, `test_app.py`, `test_setup_guide.py` (80 passed, 2 skipped); all 68 pages walked in Chrome in the offline demo and signed in on a temporary server, at 1440 and 390 wide, with no script error and no sideways page scroll; all 19 themes applied from the picker with 19 distinct headers; text contrast of the six new themes scanned on every demo page (4.5:1 or better). `tests/browser.cjs` stops at line 330 (`#console-key`) on main as well, before the theme step, so its updated theme step was checked by a separate script. Not run: the full Python suite, PostgreSQL, image build.
- Watch — `.table-scroll` now scrolls sideways everywhere (it had no rule of its own on 8 of 13 pages). `.ops details>summary` draws its own chevron except for `.audit-row`, `.ns-client`, `.auth-line`, `.net-settings` and `.auto-menu`; a new disclosure with its own marker must join that exception. `#account-settings` is hidden in the wide sidebar; the name row opens the account page.

## 2026-12-24 · Claude · Cable and optic health

- Branch `claude/cable-optic-health` · base `8072e80` (main) · tip is the commit adding this entry.
- Feature — New Troubleshooting › Cables and optics: ports with damaged frames, half duplex or a lower speed than before, and fiber optics that lose light, with the reason, what to do and 90 days of history.
- Feature — A fiber whose light fades is reported before it reaches its limit, with an estimate of the days left.
- Feature — These problems also show in Monitoring and on the NOC dashboard, and end by themselves when the port is healthy. Administrators can mark a cable or optic as fixed.
- How — `drivers.LinkMonitor` (IOS XE, NX-OS, EOS, Junos, SONiC, OS10), `ClassicCatalyst.links` and `SnmpSwitch.links` read error counters, duplex and light about every 15 minutes, at most 8 s more over HTTPS. `link_health.py` keeps them and holds the rules. `cables.js` is the page. Guide: docs/cable-health.md.
- API and data — `GET /links`, `GET /devices/{uid}/links?port=`, `POST /devices/{uid}/links/fixed` (administrators). A poll result may carry `_links` (`remote_results.Link`); connectors without this release send none, and then only speeds are checked. Issue kinds `cable_errors`, `link_slow`, `optic_weak`. `poll.store_sample` takes an optional `links`.
- Migrations: **127** (`link_state`, `link_history`, `link_resets`).
- Checks — Full suite on SQLite in four parts: 2,214 passed, 39 skipped. Six tests that count the reads of a poll failed and now expect the cable reads (`test_app.py`, `test_platforms.py`); they pass. `test_reboots.py::test_site_time_zone` could not remove its temporary folder once and passed alone. The storage rules of `test_link_health.py` also on PostgreSQL 16. `ruff`, `node --check`, and the page in Chromium: demo (desktop, phone) and a local server with simulated readings, including Mark as fixed. Not run: a real switch, image build, `tests/browser.cjs`.
- Watch — A central server must run this release before connectors do: an older one refuses a result with `_links`, because `remote_results.Switch` forbids unknown keys. Not read: error counters and light of Aruba, Cisco Business, UniFi, Meraki and FortiSwitch; IOS XE gives no limits of its transceivers, so only weakening light is seen there. The NX-OS transceiver field names come from published examples.
- Next — Read one real switch per platform through Administration › Device testing.

## 2026-12-23 · Claude · Capacity forecasts

- Branch `claude/capacity-forecast` · base `8072e80` (main) · tip is the commit adding this entry.
- Feature — New Overview › Capacity: when uplinks, power over Ethernet budgets and DHCP ranges run out, such as "in about 6 weeks", with the days behind it and the likely range.
- Feature — New alert rule and recommendation: something is full or will be within 30 days.
- Feature — Overview › History shows how much PoE power a Catalyst, Aruba AOS-CX, FortiSwitch or SNMP switch delivers.
- How — `capacity.py` keeps one number per full day and finds the trend with a seasonal Kendall slope (same weekdays compared), starting again after a jump. 21 days are needed; no date beyond a year or three times the measured days. The worker runs every 6 hours in `poll.py`. Page: `capacity.js`. Guide: docs/capacity.md.
- API and data — `GET /capacity`, `GET /capacity/days`. Poll results of switches gain `poe` (`unit`, `used`, `budget`), history figures `poe` and `poe/<unit>`. Alert kind and recommendation `capacity`/`capacity_forecast`. One more RESTCONF read per Catalyst poll, one REST read per AOS-CX poll, two walks per SNMP switch.
- Migrations — **125** (`capacity_days`, `capacity_forecasts`).
- Checks — Full suite on SQLite in three parts before the last fixes: 2,250 passed, 39 skipped, 3 failed on the new PoE reads; fixed and passed since with the driver, history and recommendation tests. `test_capacity.py`, `test_history.py` and `test_recommendations.py` pass on PostgreSQL too. No new mypy findings. The page clicked through in Chromium with made-up days, desktop and phone. Not run: real devices, image build.
- Watch — PoE field names come from published YANG, the RFC and open-source drivers; no real switch was read. No forecast has been compared with what really happened. NX-OS, EOS and AOS-CX uplinks have no traffic figures and so no forecast.
- Next — Look at PoE figures of a real Catalyst and AOS-CX next to `show power inline`.

## 2026-12-23 · Claude · Alert email: Stratum registers its own Microsoft app

- Branch `claude/project-thread-omtj9p` · base `6f835fd` (2026.12.22.15 alert email, itself on main `bb2373c`) · tip is the commit adding this entry. Local only, not pushed.
- Feature — Sign in with Microsoft now sets itself up: sign in once as a Microsoft 365 administrator and Stratum registers its app, permissions and secret for you.
- Feature — Alerts warns 30 days before the Microsoft sign-in app's secret expires, and Renew with Microsoft replaces it.
- How:
  - `mail.setup_start` asks for a device code with Microsoft Graph Command Line Tools (`14d82eec-…`), scopes `Application.ReadWrite.All DelegatedPermissionGrant.ReadWrite.All`, no `offline_access`. The device code is sealed in `mail_oauth_flows` (pending `{"setup": "microsoft"}`; `callback` refuses such rows).
  - `mail.setup_poll` checks the token once per call; on success it runs `_register` with the token in memory only: `POST /applications` (AzureADMultipleOrgs, redirect, delegated Mail.Send/User.Read/offline_access/openid/email), `addPassword` (730, 365, 180, 90 days until a policy accepts), `POST /servicePrincipals`, `POST /oauth2PermissionGrants` AllPrincipals (best effort). Deletes the app again if no secret can be added. Renewal reuses `object_id`, adds a secret, removes the old `key_id`, adds the redirect if missing.
  - Saved in `mail_apps.microsoft` with `object_id`, `key_id`, `secret_expires`, `consented`; `save_apps` keeps those while the client ID and secret are unchanged. `mail.secret_notice` → `GET /mail` `notice` (platform administrators).
  - Console: card Sign in with Microsoft with no app → `mailMicrosoftSetup` (code, devicelogin tab, waits, then "Now sign in to the mailbox"); Sign-in apps panel puts the manual steps under "Set it up by hand".
- API and data: `POST /mail/apps/microsoft/setup`, `POST /mail/apps/microsoft/setup/check {id}` → `waiting | done | failed`. No migration.
- Checks: pytest test_mail (11, also on PostgreSQL), test_alerts, test_automations, test_app, test_administration; ruff; node --check; browser on a local server with a fake Microsoft (code panel, done state, Sign-in apps panel). Not run against a real Microsoft tenant.
- Next — Sam: on the dev server (https), Alerts › Email delivery › Sign in with Microsoft, sign in as an administrator.
- Watch — Tenants that block the device code flow with Conditional Access fall back to the manual steps; the message says so.

## 2026-12-23 · Claude · What a change would disconnect

- Branch `claude/change-impact` · base `8072e80` (main) · tip is the commit adding this entry. Waits for sam's approval to merge.
- Feature — Before a switch restarts or a port is shut, Stratum lists what loses its connection: switches, access points, phones, virtual machines, clients and whole sites. It says which devices keep their connection over a second path.
- Feature — A warning when a port is Stratum's own way to that switch, when a site loses its internet connection or VPN tunnel, and when the site connector is cut off.
- Feature — The list is part of Configure port, changes to several ports, scheduled restarts and updates, firmware rollouts (per wave), UniFi wizards, approvals and the port bounce in the phone app.
- How — `impact.py` matches cables on the server as `diagram.js` does in the browser (LLDP, CDP, diagram corrections), takes the device or port away and looks what still reaches an internet link or firewall. Clients come from `client_places`. `impact.slot(targets, effect)` in `impact.js` draws the box in any dialog and fills itself in.
- API and data — `POST /impact` (administrators, read only) with `targets` and `effect`. `GET /approvals` requests gain `impact`. No migration.
- Checks — `test_impact.py` (19) on SQLite, 18 of them on PostgreSQL 16 too; full suite on SQLite in four parts: 2,212 passed, 39 skipped, 0 failed; `ruff check` and `ruff format` on the changed files; Chrome on a simulated site: port form, several ports, restart, rollout waves (review answer simulated), approval, phone app, 390 px, no page errors; 500 switches with 20,000 clients answer in 0.5 s. Not run: a real network, the UniFi wizard in a browser, `tests/browser.cjs`, image smoke.
- Next — Compare the list with a real site before trusting it, first where the second path is known. Port-channel members are not in any poll, so shutting a port-channel itself says it cannot tell. The approval of a whole rollout shows no box yet.
- Watch — `claude/safe-undo` changes `portconfig.js` (one line under the warnings) and `port_config.py`; the GUI and themes thread changes `style.css`. This branch adds `showImpact` and `#pc-impact` to `portconfig.js` and the `.impact` block at the end of `style.css`.

## 2026-12-23 · Claude · See and add VRFs

- Branch `claude/vrf-management` · base `8072e80` (main) · tip is the commit adding this entry. Waits for sam's approval to merge.
- Feature — VRFs on a switch and on Network › Routing: see a switch's VRFs with their interfaces, and add one on Cisco IOS XE, IOS and NX-OS, Arista EOS and HPE Aruba AOS-CX. Stratum shows the configuration first, checks the result and removes the VRF again if the switch did not take all of it.
- Feature — For Juniper Junos, Dell OS10 and SONiC, Stratum writes the VRF commands to paste.
- How — `drivers.vrf_job` (job kinds `vrfs` and `vrf` inside `port_job`), `vrfs.py` for the plan and requests, `portConfig.vrfs` in `portconfig.js`. Jobs use `port_jobs` with the port name `(VRFs)`. `_PortNexus`, `_PortArista` and `_PortIos` gained `show(line)`, and `_PortArista.hold(lines)` is the commit-timer part of `apply`.
- API and data — `GET` and `POST /devices/{id}/vrfs`, `POST /devices/{id}/vrfs/read`. A poller's outcome may carry `vrfs`. Approval kind `vrf`. Platform capability `vrfs`. An older connector answers `unsupported` and the dialog says it is still updating.
- Migrations: none.
- Checks — Full suite on SQLite (2,217 passed, 39 skipped); `test_vrfs.py` on PostgreSQL 16; ruff, `node --check`; clicked through in Chromium against simulated switches, desktop and phone. Not run: image build, `tests/browser.cjs`, real switches.
- Next — One VRF on a spare real switch of each platform, then moving routed interfaces into a VRF with their addresses kept, and removing a VRF.
- Watch — Follows the Port changes switch in Settings › Device writes, which is on by default. See [docs/vrfs.md](docs/vrfs.md).

## 2026-12-23 · Claude · DHCP/DNS agent hardening

- Branch `claude/agent-hardening` · base `33ed686` (main) · tip is the commit adding this entry. Waits for sam's approval to merge.
- Feature — The DHCP/DNS agent keeps reporting when its site connector restarts while Stratum is out of reach, and follows a connector that moves to another address.
- Feature — New alert rule: a DHCP/DNS agent stopped reporting or cannot read its server.
- Feature — The agent's tray icon and the Windows Application log say what is wrong: connector out of reach, certificate changed, removed from Stratum, or the server's address not in the site's networks.
- Feature — Sites › DHCP/DNS agents shows each agent's version as the Stratum version it runs, like the server and the connectors, and whether it is up to date or still updating itself.
- Fix — DHCP/DNS agents behind a Docker connector with a current image now update themselves too.
- Fix — A DHCP or DNS read that fails no longer makes reservations disappear from IP addresses for up to an hour.
- Fix — A server with the DHCP or DNS administration tools but without the role no longer reports a problem.
- Fix — A DNS problem stays visible until it is over, instead of two minutes in each hour.
- Fix — A problem an agent reported clears on a server without DHCP scopes.
- Fix — Upgrading or stopping the agent no longer waits for a long read of the server.
- How — `dhcp_role.py` 2.2.0: `run_once` greets the connector before it reads (`reach`), never raises for a passing failure and returns `state`; `AgentError.kind`; error `code` on the link (`unknown`, `outside`, `starting`, `busy`, `code`); `follow` takes `connectors` from the hello answer; `powershell(stop=)` on `Popen`; `AuditLog` reads appended lines; `Collector` keeps hashes, reservations and the full-read time when a read failed and keeps DNS problems in `dns_problems`; roles are the Windows services `DHCPServer` and `DNS`. `Listener(state=)` keeps `dhcp-agents.json`, limits connections and pairings, sends 200 reports per exchange, removes only what was delivered and sends a pairing again after a lost exchange. `connector.agent_port` retries a held port. `site_service.AGENT_STATES`, `agent_event`, `Host.failed`.
- API and data — `jobs["dhcp"]["agents"]` gains `link` (`a` addresses, `p` certificate fingerprints) and its digest covers it. Setup codes gain `p` when a site's connectors have different certificates. A report with a `problem` key is a head report (`Report.head`). Alert kind `agent` (`client_identity.agent_alerts`). What an agent reports about scopes, leases and names is unchanged. `message["dhcp"]` gains `release` (what the connector can hand to agents; `None` asks the hub for its bundle, answered in `jobs["dhcp"]["release"]`), and `agents_seen` now carries each agent's `release` and is read by the hub (`client_identity._running`). `GET /dhcp-servers` gains `version`, `update` per agent and `release`.
- Migrations: **123** (`dhcp_servers.code_version`).
- Checks — Full suite on SQLite in four parts on the final code: 2,191 passed, 39 skipped, 3 failed, none in this work: `test_connectors.py::test_assignment` fails on main too, `test_connector_downloads` only lacked the 0.10.1 installers in that checkout (it passes on Windows with them), and `test_radius_auth.py::test_alerts` passes when run again. `test_agent_hardening.py` (25, with an agent that updates itself through a real `Listener` and goes back again), `ruff check` and `ruff format` on every changed Python file, `node --check` on `alerts.js` and `clientdetail.js`. On a Windows 11 PC without the DHCP and DNS roles: both MSIs built, `verify_tray.py` on both, 125 tests, both PowerShell scripts in real Windows PowerShell and a 60 second read ended at once by stop; install trial: 0.10.1 over a paired 0.10.0 with both roles, the connector stopped and started (the agent waits, then reports again by itself, with both lines in the Application log), the agent removed in Stratum (tray: Removed from Stratum), clean uninstall. Not run: PostgreSQL, the two PowerShell scripts on a real DHCP or DNS server, the page in a browser.
- Field agents — an agent paired by 0.7.0 or later takes `dhcp_role.py` 2.2.0 by itself from its connector's signed release (tested end to end in `test_an_installed_agent_updates_itself_through_its_connector`). Only the tray words, the Application log lines and the stop during a read need MSI 0.10.1.
- Watch — `test_ipam.py::test_powershell_gets_an_empty_line_at_the_end` now stands in for `subprocess.Popen`. A connector must run this release before it tells agents where connectors are; older agents ignore it. An only connector that is reinstalled still needs a new setup code.
- Next — Run both PowerShell scripts on a real Windows DHCP and DNS server.

## 2026-12-23 · Claude · Provider logos that went missing

- Branch `claude/isp-logo-fix` · base `ffa4c71` (main) · tip is the commit adding this entry. sam asked for the merge on 2026-12-23.
- Fix — Provider logos no longer disappear when a site gets a new public address, or when the address belongs to one of the regional networks of Comcast, Spectrum, AT&T, Verizon and other large providers.
- Fix — A site whose firewall sits behind the provider's router shows the provider and its logo on the firewall's own line. A public IPv6 address no longer stops the lookup for every site.
- How — `isp.adopt` gives a new address the provider of a known block; `due` waits 15 minutes for new addresses, not 6 hours. `provider_logo.BRANDS` and `websites` find the brand by the registered name when PeeringDB has no website or that one gives no logo; `logos` tries again at once when the websites changed, else after 6 hours. A table without a known address no longer clears its provider. A picture that does not load becomes the letters.
- API and data — `isp.connections[].address` in `GET /internet` is the connector's address when the site's only link has a private one. New setting `STRATUM_IPTOASN_V6_URL`; the IPv6 table is downloaded only when a site has such an address.
- Migrations: none.
- Checks — Full suite on SQLite (2,020 passed, 39 skipped); `test_internet.py` on PostgreSQL; ruff, `node --check`; the page in Chromium with a simulated site on AS33491 and the real Comcast logo, and with a logo that fails to load. Real websites gave a logo for Comcast, AT&T, Verizon, T-Mobile, Cox, Lumen and Optimum. Not run: image build, a real site.
- Watch — The cause on sam's server is inferred, not seen there. Spectrum, Frontier, Mediacom and Starlink gave no logo or could not be tried from the build machine.

## 2026-12-23 · Claude · Speed test: steady results when the test server pauses

- Branch `claude/speed-test-polish` · base `5daa2fa` (main) · tip is the commit adding this entry. Not merged: waits for sam.
- Fix — Speed test results no longer drop when the test server is slow to answer. Another connection takes over and those waits are left out of the figures.
- Fix — A single unanswered latency check no longer fails the whole speed test, and tests finish sooner.
- Fix — A busy site connector no longer makes a fast line look slow.
- Feature — Speed test results show what the line usually reaches and point out a result well below it.
- Why — `speed.cloudflare.com` now holds some requests of any size for 2 to 4 seconds (its own `Server-Timing: cfSpeedWorker;dur=3757`) and leaves some uploads unanswered. The measuring code had not changed since `fb918d0`; it counted those waits as the line.
- How — `wan_speed.py`: up to 12 connections with six moving data (`staff`, `stuck`, `spare`), rate from quarter-second readings without the slowest quarter and fastest tenth (`Meter.steady`), latency checks asked again (`quiet`), a shorter Python thread switch interval during a test, uploads of at most 4 MiB.
- API and data — a result has an optional `waits` count. Connectors get the change by signed update; older ones keep working. Migrations — none.
- Checks — Full suite on SQLite: 2015 passed, 39 skipped, 1 failed: `test_remote_guard.py::test_remote_delivery[offline]`, a timing test that ran beside three other shards and passed three times out of three alone. `ruff`, `node --check`, and Chromium against a local server, connector and the demo, desktop and phone. Against Cloudflare: three runs 899 to 1137 Mbps down in 10 to 15 s, the old code 465 to 1060 in 10 to 29 s. Not run: PostgreSQL (no query changed), image build, `tests/browser.cjs`, a real site connector, Windows.
- Watch — Cloudflare promises nothing for these endpoints. `STRATUM_SPEEDTEST_URL` takes a server of our own.

## 2026-12-23 · Claude · Ping test from site connectors

- Branch `claude/ping-test` · base `5daa2fa` (main) · tip is the commit adding this entry. Not merged: waits for sam.
- Feature — New Troubleshooting › Ping test: ping a device or any address of a site from that site's connector and watch loss, latency and jitter come in, one ping a second.
- Feature — When no ping is answered, the test also tries the device's management ports, so a device that ignores pings is told from one that is off.
- How — `ping_probe.py` in the connector, on the ICMP sockets of `site_probe.py`. `pings.py` queues, checks and stores; its worker pings for sites without a connector, and only their devices. `pings.js` is the page. Guide: docs/ping-test.md.
- API and data — `GET`, `POST /pings` (administrators). Exchange key `ping` both ways, shaped like `speed`; older connectors send none and get none. An update waits for a running ping test, like for a speed test.
- Migrations — **121** (`ping_tests`). 117, 119 and 120 are on unmerged branches; 118 was left for client profiles.
- Checks — Full suite on SQLite in four parts: 2033 passed, 39 skipped. `test_pings.py` on PostgreSQL (pgserver). Ruff on the changed files, mypy on the new ones, `node --check`. The page in Chromium against a real server and connector exchange with real pings on one Linux host, wide and at 390 px, and in the demo. Not run: image build, `tests/browser.cjs`, helm lint, Docker or Windows connectors, real devices.
- Next — Run it from a Docker and a Windows connector at a real site.
- Watch — `claude/bulk-port-changes` and `claude/client-vpn` both hold a 119.sql. The speed test thread works in `troubleshooting.js`; this branch does not touch it.

## 2026-12-23 · Claude · Quarantine a client from its profile

- Branch `claude/client-quarantine` · base `e653028` (`claude/client-profiles`, PR 53) · tip is the commit adding this entry. Not merged: waits for sam.
- Feature — Quarantine a client from its profile: move its switch port to an isolated VLAN, shut the port, or block it on the wireless controller. You review the exact change first, and one click puts everything back.
- Feature — New page Security › Quarantine: who is held and why, what ended, and the quarantine VLAN of each site. Clients in quarantine are marked in the Clients list.
- Feature — A quarantine can end by itself after 1 hour to 1 week, and Stratum keeps trying if the switch does not answer.
- Feature — New alert rule for a client that got out of quarantine: on another port or site, still connected, on a port somebody changed, or probably back under another MAC address.
- Feature — Suspicious clients and DHCP and ARP findings have a Quarantine button.
- How — `quarantine.py` plans, starts, releases, follows and watches. Port quarantines are `port_config` jobs (read, reviewed fields, read back, restored on a mismatch); `undo` keeps the port before and during, and a release merges when something else changed. Blocks are port jobs with `{"kind": "block"}` and port `(Client)`, run by `drivers.client_block` for `BLOCKERS` (c9800, fortigate, unifi), centrally or at the connector. `port_config.record` calls `quarantine.job_done`. `quarantine.worker` runs in `poll.py` (15 s, watch every 60 s, primary only). Approvals kind `client` calls `quarantine.refused` and `send_approved`. Guide: docs/client-quarantine.md.
- API and data — `POST /clients/quarantine/about`, `POST /clients/quarantine` (plan, then send with `approve`), `GET /quarantine`, `POST /quarantine/settings`, `POST /quarantine/{id}/release`, `/timer`, `/close`. Administrators, inside their site. `/clients/profile` gains `quarantine`, `/clients/facts` gains `quarantined`. New device write switch `quarantine` (off), alert rule kind `quarantine`, port job codes `already_blocked` and `quarantine_off`.
- Migrations — 120 (`quarantines`, `quarantine_settings`). 119 is claimed by both `claude/bulk-port-changes` and `claude/client-vpn`.
- Checks — `test_quarantine.py` (21) on SQLite and PostgreSQL 16; full suite on SQLite (2049 passed, 39 skipped); ruff; `node --check`. Clicked through in Chromium on a local server with a simulated switch and controller, wide and at 390 px. No hardware.
- Next — A real switch, Catalyst 9800, FortiGate and UniFi console. ArubaOS 8 and Meraki.
- Watch — The UniFi block uses the console's own undocumented command, beyond the two UniFi writes sam approved earlier, so it sits behind the new switch. Connectors older than this server answer a block with "unsupported" and change nothing. `claude/bulk-port-changes` and the hardening branch also edit `approvals.py`.

## 2026-12-23 · Claude · Client VPN: who is connected

- Branch `claude/client-vpn` · base `5daa2fa` (main) · tip is the commit adding this entry. Not merged: waits for sam.
- Feature — New Network › Client VPN page: see who is connected to the remote access VPN of your Palo Alto, FortiGate, Cisco, Check Point and WatchGuard firewalls, with their VPN address, public address, computer, time connected and traffic.
- Feature — Client VPN history: who was connected, from where and for how long, with a chart of connected users, search, and a notice when one user is connected from two places.
- Feature — Palo Alto firewalls take an optional read-only API key to list GlobalProtect users.
- How — `drivers.SnmpFirewall.remote_clients` adds `_vpn_clients` to a poll: `PanosClients` (XML API, one fixed op command), `FortiClients` (REST `monitor/vpn/ssl` and `ipsec`, else fgVpnSslTunnelTable), crasSessionTable for ASA and FTD, raUsersTable for Check Point. `vpn_clients.py`: `from_log` reads connects and disconnects of all five vendors out of firewall syslog, `sync` and `log` keep one session per connection, `lookup` serves other pages. `vpnclients.js` is the page. Guide: docs/client-vpn.md.
- API and data — `GET /vpn/clients`, `GET /vpn/clients/overview`. `api_token` of `POST /devices/{id}/edit` and the certificate trust now also work for `panos`. History kind `vpn` (90 days, 400 with an external PostgreSQL server). `vpn_sessions` is in `dbfailover.HISTORY`, so it is not mirrored to the onboard fallback. Monitor-only accounts get numbers only. Older connectors send no `_vpn_clients`; the page then says to update them.
- Migrations — **122** (`vpn_sessions`, `vpn_reads`). It was 119 on the branch, which bulk port changes took first.
- Checks — Full suite on SQLite in four parts: 2057 passed, 39 skipped, 1 failed (`test_snmp_query.py::test_firewall_driver`: a FortiGate read over SNMP got a VPN user count of 0). Fixed, then that test, `test_vpn_clients.py` and `test_firewall_vendors.py` passed; the rest was not repeated. Before that fix, on PostgreSQL 16 (a stand-in for `pgserver`): `test_vpn_clients`, `test_history`, `test_database_failover`, `test_offboard`, `test_tenant_isolation`, `test_firewall_logs`, 116 passed, 4 skipped. Ruff, `node --check`. The page in Chromium with simulated users, at 1440 and 390 px, without script errors. Not run: image build, `tests/browser.cjs`, a Windows connector build, any real firewall.
- Next — Compare each vendor's list with the firewall's own monitor page.
- Watch — API answers, SNMP tables and log lines follow vendor documents, not captures. Check Point gives no names over SNMP and WatchGuard no list at all, so both need their syslog. User names and public addresses are stored in plain text.

## 2026-12-23 · Claude · Bulk port changes: one approval, trunk VLANs, undo

- Branch `claude/bulk-port-changes` · base `5daa2fa` (main) · tip is the commit adding this entry. Not merged: waits for sam.
- Feature — Change many switch ports at once with a single approval: the second administrator sees every port with its value before and after, and approves or rejects them together.
- Feature — Add or remove VLANs on many trunks at once. Each trunk keeps the rest of its own list.
- Feature — Undo a bulk port change with one click, right after it was applied.
- Feature — Select all now takes every port that matches your filter, and each switch page has a Change ports button. PoE is on the main form, and speed, duplex and storm control can be set in bulk too.
- Fix — A bulk port change now warns when a VLAN was not seen on a switch, and says when a switch was not saved to startup.
- How — Selecting several ports existed since PR 38; with approvals on, it made one request per port. `port_config.bulk` stores one `change_requests` row per port with a shared `batch`, and `approvals.decide_batch` answers the ids that were on the screen, all or none. Everything after the approval (push, advance, driver re-read, read-back, audit) is unchanged and per port; `advance` sends a batch in the order of `position`. Trunk VLAN edits and Undo are computed in portconfig.js from the settings just read, then planned by the server like any other change.
- API and data — `POST /port-changes` (up to 200 ports, only while approvals are required), `POST /approvals/batch` (`what`, `ids`, `note`). Items of `GET /approvals` gained `batch`, `position` and `saves`; the list holds up to 600 rows. The sidebar counts a bulk request once.
- Migrations — **119** `change_requests.batch`, `change_requests.position`. 117 and 118 are left for the notes and client profile threads.
- Checks — Full suite on SQLite before trunk VLAN edits, Undo and the transaction fix below: 2017 passed, 39 skipped, 1 failed (`test_connectors.py::test_assignment`, fails the same way on untouched main here). After them: approvals, port configuration, phone app, ChangeGuard, vPC, deploy, audit, tenant isolation and failover suites on SQLite, and `test_approvals.py` (18) and `test_port_config.py` (28) on PostgreSQL. End to end in Chromium against two simulated 48-port Catalysts with two administrators, up to 96 ports in one request. `bulk` writes before it reads, so SQLite holds one transaction around the savepoints. `tests/browser.cjs` stops at line 330 (`#console-key`), as on main; its changed part was run on its own and passes. Not run: image build, helm lint, real switches.
- Next — Try a bulk VLAN and PoE change on spare ports of a real Catalyst. Undo for an approved bulk change.
- Watch — PR 49 also changes `approvals.py` and `approvals.js` (firmware approvals). Without approvals the browser drives the change port by port, so closing the window stops it before the next port.

## 2026-12-23 · Claude · RADIUS log in plain sentences

- Branch `claude/radius-logs` · base `5daa2fa` (main) · tip is the commit adding this entry. Not merged: waits for sam.
- Feature — New RADIUS log under Authentication: failed and passed sign-ins, devices that connected or disconnected, and RADIUS server trouble, each as one plain sentence with everything known about it one click away. Filter, search and download it as CSV.
- Feature — Authentication pages tie users, MAC addresses and IP addresses together: when RADIUS does not send an IP address, Stratum shows the one it saw the device with at that time.
- Fix — User names read the same on every Authentication page, with the domain beside the name.
- Fix — One sign-in reported by both a switch and RADIUS accounting is counted once, and a session keeps its place in the history when a restarted switch uses its number again.
- How — `radius_journal.py` builds the lines from `radius_events`, `radius_sessions`, `radius_outages` and `radius_checks`; it stores nothing. `radius_logs.named` splits a user name into name, domain and kind of account. `radius_auth.Addresses` finds a device's address at a moment: its RADIUS session first, then `client_places` (netsearch.py). Names and addresses are read 400 MACs at a time, where names stopped after 400 before.
- With `claude/client-profiles` — `radius_auth` shows the maker of a device (`vendor` on every row) when `mac_vendors.py` is there and nothing when it is not. Device pages and log lines link to `clientDetail.openFor` when it exists. `radiusView.lookup(q)` opens a user, MAC or IP address in Users and devices from other pages.
- API and data — `GET /authentication/log` (site, hours, kind, q, limit), `POST /authentication/log/export` (CSV up to 20,000 lines, cells cannot start a formula, recorded in the audit log). Every row of the other answers gains `name`, `realm`, `account` and `ip_from`; sign-in rows gain `ip`. `identities` subject `name` of a user is now without the domain, the full one is in `user`. Alert labels use the short name too. Both routes need more than monitor-only access.
- Migrations — none.
- Checks — every test file on SQLite, in parts: no failures (1917 passed outside the radius files; radius files and test_app after the last change also pass). `test_radius_journal.py` and `test_radius_auth.py` on PostgreSQL 16: 40 passed before the vendor and profile links were added, which use no new query; after them both files pass on SQLite, alone and together with `claude/client-profiles` (485b2d2), and Chromium opens the client profile from a log line. `ruff check` on the changed files, `mypy` on the three modules, `node --check`. Chromium with made-up data: 11 checks on the new page at 1440 and 390 pixels, no script errors. Not run: the whole suite on PostgreSQL, an image build, `tests/browser.cjs`, anything against a real RADIUS server or switch.
- Next — Drop the guard around `import mac_vendors` once `claude/client-profiles` is on main. Keep the earlier addresses of a session that changes address.
- Watch — A session holds only its latest IP address, so an address search can miss one a device had earlier in the same session. Health check lines are exact to five minutes.

## 2026-12-23 · Claude · Device vendor from several clues

- Branch `claude/client-profiles` · base `5daa2fa` (main) · on top of 485b2d2 · tip is the commit adding this entry. PR 53, not merged: waits for sam.
- Feature — The vendor of a client is now worked out from more than its MAC address: what it tells the DHCP server and the switch, its host name and the operating system it behaves like. An iPhone with a private address shows as Apple.
- Feature — A client's profile explains how its vendor was worked out, clue by clue, with how sure Stratum is.
- Feature — A computer with an Intel or Realtek network adapter is no longer listed as made by Intel or Realtek: it shows the adapter's maker as an adapter.
- Fix — Virtual machines and containers on QEMU/KVM, Proxmox VE and Docker were shown as phones with a private address.
- How — `mac_vendors.discover(mac, vendor_class=, hostname=, system=, advertised=, host=)` weighs the clues (weights in docs/client-profiles.md) and returns `name`, `confidence`, `level`, `source`, `evidence`, `adapter`, `private`, `component`. `COMPONENTS` lists parts makers, `SOFTWARE` the unregistered blocks of virtualization software, `MAKERS` and `NAMED` the makers found in free text and host names. `client_profile.profile` reads the CDP or LLDP platform of the client's own port from the switch's latest report when the client is the only neighbor there.
- API and data — `/clients/profile` gains `maker`; `vendor` (the registry entry) stays, and is the software entry for a virtual machine block. `/clients/facts` vendors changed from a name to `{name, level, source, private, adapter}`. `mac_vendors.name` and `lookup` are unchanged (PR 51 uses `name`).
- Migrations — none.
- Checks — `test_client_profile.py` (14) on SQLite and PostgreSQL 16; client identity, search, deploy and tenant isolation suites on SQLite; ruff; `node --check`. Clicked through in Chrome on a local server: an iPhone with a private address, an Intel desktop, a Polycom phone advertising CDP, a KVM machine. The full suite was last run on 485b2d2 (2025 passed).
- Next — LLDP system descriptions (drivers keep only the CDP platform today); device types from wireless controllers; mDNS and UPnP names heard by the connector.
- Watch — The weights are judgment, not measured. The host name clue is weak on purpose: anyone can name a laptop "iPhone".

## 2026-12-23 · Claude · Client profiles and MAC vendor names

- Branch `claude/client-profiles` · base `5daa2fa` (main) · tip is the commit adding this entry. Not merged: waits for sam.
- Feature — Click a client under Network › Clients to open its full profile: who made it, every IP address and user it had, where it has been plugged in or connected, its sign-ins, traffic and security findings, and a history of what happened, in six tabs.
- Feature — Clients now shows the vendor of each device, from its MAC address, and the user signed in on it. The search finds clients by vendor or user name.
- Feature — Private (randomized) MAC addresses of phones and laptops are marked as private instead of being given a wrong vendor.
- Feature — A profile lists related devices: other devices the same user signed in on, and the same phone or laptop seen under another private address.
- How — `mac_vendors.py` reads `mac_vendors.tsv.gz`, the IEEE registry (MA-L, MA-M, MA-S; 54,895 blocks from the npm package oui-data 2.1.87), so no address leaves the server. `client_profile.py` builds the profile on top of `client_identity.detail` from `client_places`, `client_identities`, `firewall_leases`, `ip_sightings`, `radius_sessions`, `radius_events`, `radius_certificates`, `flow_usage`, `ip_conflicts`, `arp_threats` and `dhcp_sources`; every read tolerates a missing table. `vpn_clients.lookup` (branch `claude/client-vpn`) is used when it is there. Guide: docs/client-profiles.md.
- API and data — `POST /clients/profile {site, mac | ip}` (a superset of `/clients/detail`, which stays), `POST /clients/facts {site, macs}`. Browser: `clientDetail.openFor({site, mac, ip, name})` opens a profile from anywhere, `siteClients.find(site, mac, ip)`. The profile calls `radiusView.lookup(q)` for a user when that exists, else opens Users and devices. No writes, no audit entries.
- Migrations — none. 117 is `claude/notes`, 119 `claude/client-vpn`; 118 was kept for this branch and is free.
- Checks — `test_client_profile.py` (12) on SQLite and PostgreSQL 16, with the client identity, search, deploy and tenant isolation suites; full suite on SQLite (see the pull request for the count); ruff; `node --check`. Clicked through in Chrome on a local server with a seeded site (administrator, wide and 390 px) and in the offline demo. Not run: `tests/browser.cjs` (its Clients header check now expects the User column), image builds, a viewer in the browser (the API test covers viewers).
- Next — A real site with Authentication and a DHCP/DNS agent. Link MAC addresses on the Authentication pages to the profile and show the vendor there. Traffic of earlier addresses of a device.
- Watch — `claude/notes` (PR 50) adds a `<section data-notes>` after the nickname section in `clientdetail.js` `draw()` and a `notesView.mount()` after `body.innerHTML`: here the nickname is drawn inside `tabsParts.overview` and in the fallback branch of `draw()`, so the merge needs the section in both and the mount kept. `claude/radius-logs` (PR 51) changes nothing this reads. Viewers get vendor names in the profile but not in the list, because their MAC addresses are shortened.

## 2026-12-23 · Claude · Notes on sites, devices, ports, access points, VLANs and clients

- Branch `claude/notes` · base `5daa2fa` (main) · tip is the commit adding this entry. Not merged: sam merges later.
- Feature — Write notes on a site, device, port, access point, VLAN or client. Each note shows who wrote and changed it, and important ones can be pinned to the top.
- Feature — New Operations › Notes page with every note in one place, with a search and filters by site and kind. Search shows matching notes too.
- Feature — A small sign in the lists of sites, devices, interfaces, access points, VLANs and clients shows what has notes.
- How — `notes.py` (one table, one subject check for every call), `notes.js`: `notesView.mount(element, about)` fills a container and keeps unsaved text across redraws, `notesView.mark()` writes the sign. Guide: docs/notes.md.
- API and data — `POST /notes/about`, `/notes/search`, `/notes`, `/notes/{id}`, `/notes/{id}/remove`, `GET /notes/marks`. Administrators write; read-only accounts read all but client notes; monitor-only accounts read none. Audit actions `add|edit|pin|unpin|remove note` with the text before and after.
- Migrations — **117** (`notes`). 118 is left for client profiles, 119 for bulk port changes.
- Checks — Full suite on SQLite: 2023 passed, 39 skipped. `test_notes`, `test_netsearch` and `test_tenant_isolation` also on PostgreSQL. Clicked through in Chromium on a local server with simulated devices and in the offline demo, wide and at 390 px. `tests/browser.cjs` stops at the `#console-key` check, on untouched main too. Not run: Docker image, Helm.
- Next — Notes in the phone app, if wanted.
- Watch — `clientdetail.js` `draw()` gained one container and a mount call; the client profile thread is reworking that function. Notes are stored as plain text.

## 2026-12-23 · Claude · Hardening pass: firmware approvals, off-box backups, lab checklist

- Branch `claude/hardening-pass` · base `2e81ca8` (main) · tip is the commit adding this entry. Not merged: waits for sam.
- Feature — Backups of Stratum itself can now leave the server, encrypted: `./stratumctl backup offsite` copies every scheduled backup to an S3-compatible bucket, an SFTP server or a mounted folder.
- Feature — The newest off-box copy is downloaded, decrypted and test-restored every week, and Health tells platform administrators when a backup, a copy or a restore check failed.
- Feature — With change approvals on, a firmware rollout and a software update of one switch now wait for a second administrator. Nothing is scheduled or copied to a switch before that.
- Feature — Device testing has five more checklist items: firmware rollout in waves, packet capture, a port change with approvals on, a port bounce from the phone and going back to an earlier backup.
- Fix — A scheduled software update test no longer fails during the first hours of each UTC day.
- How — `backup_offsite.py` (tar in 1 MiB AES-256-GCM chunks, scrypt key, layout in its docstring; `S3` with SigV4 over `http.client`, `Sftp` over asyncssh with the host key pinned, `Folder`). `system_backup.py` gains `offsite push|list|check|fetch|test|status|passphrase|keygen|hostkey`, pushes and checks from `serve`, and writes `backup-status.json` (times and outcomes only) into the state volume; `updates.backup_findings` turns it into `/system/posture` findings. Approvals: kinds `rollout` and `firmware` are scheduled in `approvals._schedule` as the requester, with every pre-check run again (`firmware_rollouts.create_approved`, `software_updates.schedule_approved`). Guides: docs/system-backups.md, docs/approvals.md.
- Security review of the write paths of 2026-12-22 (firmware rollouts, approvals, packet capture, phone app, restore plans): every route was called as a viewer, as an administrator of another site and signed out; none answered. Tenant, site scope, audit and device-write switches hold in each. The one gap was the approval rule above: a site-wide upgrade did not wait when the organization requires approvals.
- API and data — `POST /software/rollouts` and `POST /devices/{uid}/software` answer `{asked: …}` when approvals are required. `GET /system/posture` may add `backup-stopped`, `backup-failed`, `backup-local`, `backup-offsite`, `backup-restore-check`. New settings in `.env`: `STRATUM_OFFSITE`, `STRATUM_OFFSITE_PASSPHRASE`, `STRATUM_OFFSITE_KEEP`, `STRATUM_OFFSITE_CHECK_DAYS`, `STRATUM_OFFSITE_DIR`, `STRATUM_OFFSITE_S3_*`, `STRATUM_OFFSITE_SFTP_*`. `Dockerfile.updater` installs asyncssh (the version the connector pins) and copies `backup_offsite.py`.
- Migrations — None. 117 stays free.
- Checks — Full pytest on SQLite: 1930 passed, 39 skipped. New `test_backup_offsite.py` (a bucket that re-signs every request, an asyncssh SFTP server, a folder, the four signature examples from the Amazon S3 API reference), `test_deploy.py::test_offsite_copies_are_set_up_tested_and_turned_off` with the fake Docker, a rollout and an update held and approved in `test_firmware_rollouts.py`. Ruff, `node --check`, `dash -n stratumctl`, `docker compose config` with the backup profile. Not run: image build, a real bucket or NAS, PostgreSQL, `tests/browser.cjs`, real devices.
- Next — sam: choose a destination and run `./stratumctl backup offsite …`, then the lab plan (three rounds; the checklist under Administration › Device testing records the results). Review `claude/authentication` against the same sweep once it is merged.
- Watch — Scheduled restarts and Save to startup still do not wait for approval (docs/approvals.md says so). The server can delete its own off-box copies: recommend versioning or object lock on the bucket. With PostgreSQL the weekly check stops at checksums; the full restore needs `./stratumctl backup offsite verify`. The HA backup service has no state volume, so Health shows no backup findings there.

## 2026-12-23 · Claude · IP addresses names the DHCP/DNS agent as its source

- Branch `claude/ipam-agent` · base `5daa2fa` (main) · tip is the commit adding this entry. Merge to main waits for sam's approval.
- Feature — IP addresses says which DHCP/DNS agents its leases, reservations, scope use and DNS names come from, and warns when one stops reporting, still waits for setup or must update.
- Feature — IP addresses lists each agent with its scopes, leases, DNS names and last report. Where a site has no agent, administrators can add one from there.
- Feature — An address shows which DHCP server leased it and where its DNS name comes from. Unused addresses that still have a DNS name are marked.
- How — `ipam._servers` reads `dhcp_servers`, also those not paired yet; `ipam.js` `agentNote` and `agentPanel`. An agent that lists scopes without details is an old one (`old`).
- API and data — `servers` in `GET /ipam` gains `id`, `hostname`, `leases`, `names`, `state`, `old`, and `scopes` is now a count. `GET /ipam/subnets/{id}` gains `servers`, and `dhcp` and `dns_from` on addresses.
- Migrations: none.
- Checks — Full suite on SQLite (2,015 passed); IP addresses and DHCP/DNS agent on PostgreSQL; ruff, `node --check`; the page in Chromium with simulated data, wide and at 390 px. Not run: image build, a real DHCP server.

## 2026-12-23 · Claude · Authentication: RADIUS sessions, sign-ins and server health

- Branch `claude/authentication` · base `2e81ca8` (main, after the rogue DHCP and ARP merge) · tip is the commit adding this entry (one commit, so the merge commit of PR 48 verifies with `release_notes.py --check`). sam approved the merge of PR 48 on 2026-12-23.
- Feature — New Authentication section: see who is signed in to the network, on which device, IP address, switch port or wireless network and VLAN, from 802.1X, MAC sign-ins and RADIUS accounting.
- Feature — Sign-ins and failures: every failed sign-in with its reason in plain words, such as wrong password, expired certificate or unknown device, with what to look at and the users and devices that fail most.
- Feature — Users and devices: look up a user, a MAC address or an IP address. A user shows every device they signed in from, where and when. An address shows who had it at a time you choose.
- Feature — RADIUS servers and certificates: whether each server answers and how fast, timeouts, when switches had to move to another server, and server and device certificates that are about to expire.
- Feature — New alert rule for sign-in failure spikes, password guessing, one user at two sites at once, RADIUS servers that stop answering and certificates about to expire.
- Feature — Site connectors accept RADIUS accounting (UDP 1813) and Stratum reads the sign-in logs of Cisco ISE, Aruba ClearPass, Microsoft NPS and FreeRADIUS, with setup steps for each.
- How — `radius_collector.py` in the connector: accounting listener (management networks only, rate limited, each packet checked against the shared secret before it is used, answered, repeats counted once), health checks by Status-Server or a test sign-in, and the server certificate read from the start of a PEAP, EAP-TTLS or EAP-TLS sign-in. `radius_logs.py`: readers for server and Cisco switch log lines and the table of reasons. `radius_auth.py`: settings, intake, page answers, `findings()` for the Overview and the alerts. `radius.js`: the five pages. Guide: docs/authentication.md. The hardening thread reviewed PR 48, found access control sound and nothing blocking, and four points from it are in: `radius_logs.Assembler` keeps the parts of a long ISE message per tenant and site as well as per address; authenticators are compared with `hmac.compare_digest`; a sender that never proved the shared secret gives up its place when the connector's table of 512 is full (`Collector.make_room`), so made-up source addresses cannot keep a real switch out; a typed shared secret takes 16 to 128 characters and the dialog recommends the generated one.
- API and data — `GET /authentication/overview|sessions|signins|identities|servers`, `POST /authentication/settings|secret|servers`, `POST /authentication/servers/{id}/remove`. Exchange key `radius` both ways; the site's shared secret travels only to its own connectors, like SNMP credentials, and is kept in their memory, not in `site-config.json`. Older connectors send no `radius` and get none. Syslog from a registered RADIUS server is read by `radius_auth.split` and no longer stored as switch syslog. Alert rule kind `authentication`, history kind `authentication` (30 days, 90 with an external PostgreSQL server), events 2100 and 2101, listener kind `radius-acct` with two new reasons in `listeners.HELP`. Connector host: `RADIUS_ACCT_PUBLISH` in `.env`, published by `install.sh`, opened by `site-firewall.sh` and the Windows firewall rules.
- Migrations — **115** (`radius_sites`, `radius_servers`, `radius_receivers`, `radius_checks`, `radius_sessions`, `radius_events`, `radius_certificates`, `radius_outages`). `radius_events`, `radius_checks` and `radius_sessions` are in `dbfailover.HISTORY`, so they are not mirrored to the onboard fallback.
- Checks — Full suite on SQLite: 1992 passed, 39 skipped, 1 failed. The failure is `test_software_updates.py::test_schedule_checks`, which fails the same way on untouched main at this hour (it posts today's date with 00:00 and expects that to be too soon) and touches nothing here. That run was on base `71c450c`. Main then gained rogue DHCP and ARP detection (PR 47) and this branch was moved onto it: on that base the 21 suites either change touches gave 411 passed, 18 skipped on SQLite, and `test_radius_auth`, `test_lan_threats`, `test_alerts`, `test_syslog`, `test_history`, `test_mobile` and `test_tenant_isolation` gave 131 passed, 2 skipped on PostgreSQL three times in a row, after one run with a single failure whose name was not kept. Every list of `radius_auth.py` then got a second sort key, so rows with the same time or count keep their place on both databases, and `test_radius_auth` passed again on both (28). The browser click-through was repeated on the merged code: 27 of 27, no script errors, and the new Security page opens beside the Authentication pages. After the full run the readers got a guard for digits `int()` refuses and `prune` got two more deletes; `test_radius_auth.py`, `test_radius_logs.py`, `test_radius_collector.py`, `test_syslog.py` and `test_listeners.py` were run again: 158 passed, 2 skipped. PostgreSQL 16 (a local server behind a stand-in for `pgserver`, which has no wheel for Python 3.13): `test_radius_auth`, `test_syslog`, `test_history`, `test_database_failover`, `test_tenant_isolation`, `test_offboard`, `test_alerts`, `test_listeners`, `test_firewall_logs`, `test_connectors`: 170 passed, 6 skipped. `ruff check` on every changed Python file, `mypy` on the three new modules, `node --check` on `radius.js`, `app.js`, `alerts.js`, `bash -n` on both shell scripts. Chromium against a local server with made-up data: the five pages at 1440 and 390 pixels, and a 27-step click-through (period, filters, search, lookups, settings, shared secret, add and remove a server, the six setup guides) with no script errors. Not run: the whole suite on PostgreSQL, an image build, `tests/browser.cjs`, the installer scripts under `tests/`, the Windows MSI build, and anything against a real RADIUS server, switch, controller or connector host. After the review fixes: `test_radius_auth.py`, `test_radius_logs.py`, `test_radius_collector.py` and `test_listeners.py` gave 117 passed on SQLite, with new cases for parts of two organizations, 552 made-up senders and a 15-character secret (no query changed, so PostgreSQL and the browser were not run again).
- Next — Meet a real RADIUS server: real ISE, ClearPass, NPS and FreeRADIUS log lines, accounting from a real switch and controller, both checks against each product, and a Docker and a Windows connector. Then RADIUS over TLS, switch messages of other vendors, and a link from a client's page to its sign-ins.
- Watch — The log readers and the setup steps were written from each product's documentation and have not seen a real server; a line that is not understood shows as "Arrives, not understood" on the server. User names, MAC and IP addresses are stored in plain text, as on the client pages. RADIUS accounting is MD5-signed and unencrypted by design of the protocol. The Windows connector needs a new MSI for the firewall rule on UDP 1813. A second "Authentication" exists under Settings (sign-in to Stratum itself); the history setting is therefore called "Network sign-ins". The connector itself still accepts a secret of 8 characters from the hub (`radius_collector.settings`), so the hub is what enforces 16.

## 2026-12-23 · Claude · Rogue DHCP servers and ARP spoofing

- Branch `claude/rogue-dhcp-arp` · base `71c450c` (main) · tip is the commit adding this entry. Not merged: waits for sam.
- Feature — New Security › DHCP and ARP page: unknown DHCP servers, with the switch port they are on, how many clients use them, and a button to trust your own.
- Feature — Stratum remembers the MAC address of every gateway, managed device and DHCP server, and warns when another device answers for it or for other clients.
- Feature — New alert rule for rogue DHCP servers and ARP spoofing, also on phones.
- How — `lan_threats.py`. DHCP: snooping messages (every minute), option 54 in relayed client requests, firewall logs and flows. ARP: the tables of each `ipam.work` round, duplicate address and ARP inspection messages. No probe is sent and nothing is written to a device. Guide: docs/dhcp-arp.md.
- API and data — `GET /lan-threats`, `POST /lan-threats/servers`, `/lan-threats/servers/{id}`, `/lan-threats/arp/{id}`. Alert kind `lan`. Learned clients have an optional `ips` when one MAC answers for several addresses in a VLAN (before, those addresses were dropped); `ipam._seen` reads it too. `compose.connector.yaml` publishes 6767/udp on loopback unless `INTAKE_DHCP_PUBLISH` is set.
- Migrations — **114** `dhcp_sources`, `arp_bindings`, `arp_threats`. 115 is `claude/authentication`.
- Checks — Full suite on SQLite (only `test_software_updates.py::test_schedule_checks` fails, as on main shortly after midnight UTC). New `test_lan_threats.py`, `test_ipam.py`, alerts, failover and tenant isolation on PostgreSQL 16. Ruff, mypy on the new file, `node --check`, `docker compose config` of the connector. The page clicked through in Chromium with simulated reports, wide and at 390 px. Not run: image build, `tests/browser.cjs`, helm lint, real devices.
- Next — Try it with a home router on a lab port with and without DHCP snooping.
- Watch — The first MAC address seen for an address is taken as the right one. IOS, Junos and Meraki messages follow vendor documentation; AOS-CX and EOS wording is matched loosely. Older connectors send no `ips` until they update.

## 2026-12-23 · Claude · What each connector receives

- Branch `claude/connector-listeners` · base `4e8642e` (main) · tip is the commit adding this entry.
- Feature — Sites › Connectors shows what each connector is receiving: syslog, SNMP traps, NetFlow and sFlow, with the amount per minute, who sends it and when it last arrived.
- Feature — See what a connector refuses and why, such as a device outside the management networks or SNMP v2c traps, with what to do about it. Also on Syslog › Receivers.
- How — `site_receiver.ACTIVITY` counts every packet per listener and sender, taken or refused, in bounded memory; `flow_collector.py` reports to it too. `listeners.py` on the hub stores the report and puts it next to the listener states of `receiver_ports` and `flow_analysis`.
- API and data — `GET /connectors/listeners?site=&connector=` for administrators of the organization or site. Exchange key `listeners`; older hubs ignore it and older connectors send none. `flow_analysis._receivers` items also carry the connector id.
- Migrations — **116** `connector_listeners`. 115 is `claude/authentication`; 114 is left for a parallel thread.
- Checks — Full pytest on SQLite (1,888 passed on the code with packet capture; the related tests again after network-wide search; only `test_software_updates.py::test_schedule_checks` fails, the known one just after midnight UTC). New `test_listeners.py` and the receiver port, flow and connector tests on PostgreSQL 16. Ruff on the changed files, `node --check`. The card and the dialog in Chromium with simulated traffic, wide and at 390 px. Not run: image build, `tests/browser.cjs`, a real connector.
- Next — RADIUS accounting shows up once `radius_collector.py` calls `ACTIVITY` with the kind `radius-acct`; nothing else is needed.
- Watch — A device that fails the TLS handshake on 6514 is not counted: asyncio drops it before the listener sees it. The dialog says so.

## 2026-12-23 · Claude · Network-wide search

- Branch `claude/network-search` · base `f25e454` (main) · tip is the commit adding this entry. Not merged; waits for sam.
- Feature — New Network › Search page: type a MAC address, IP address, host name or VLAN and see the switch port, access point or virtual host and the site, at every site at once.
- Feature — Search also shows where a client was before, with dates, and who used an IP address earlier. The history starts with this version.
- Feature — The search box at the top of every page (Ctrl+K) finds clients on the network as well as devices and pages.
- How — `netsearch.work` (poll worker, every 2 minutes) picks one place per MAC and site from `wired_reports`, `ap_reports` and `esxi_hosts` and extends or opens a stay. `explain` and `RANK` mirror `monitor.explain`; change both together. Guide: docs/search.md.
- API and data — `POST /search` {q, limit}. Clients are for administrators only; viewers get devices, VLANs and subnets. History kind `places` (90 days, 400 with an external PostgreSQL server). `client_places` is in `dbfailover.HISTORY`, so it is not mirrored to the onboard fallback.
- Migrations — **112** (`client_places`). 113 is packet capture; 114 and 115 are taken by parallel threads.
- Checks — Full suite on SQLite (1,830 passed; only `test_software_updates.py::test_schedule_checks` fails, on main too shortly after midnight UTC). `test_netsearch.py`, history, offboarding and tenant isolation on PostgreSQL 16. Ruff, `node --check`. The page and Ctrl+K in Chromium on a local server with simulated devices, wide and at 390 px, and in the offline demo. A round with 400 simulated switches and 19,200 clients took 3 seconds. Not run: image build, `tests/browser.cjs`, real devices.
- Next — Compare the chosen port with real switches, above all behind phones and unmanaged switches.
- Watch — Stratum now keeps where each client was, in plain text like `client_identities`. Settings › History sets for how long.

## 2026-12-23 · Claude · Packet capture on demand

- Branch `claude/packet-capture` · base `64eafd3` (main) · tip is the commit adding this entry. Open for sam's review, not merged.
- Feature — New Troubleshooting › Packet capture page for administrators: capture for up to a minute on a Linux site connector's network card or on a port of a Catalyst switch, look at the first packets, and download the pcap for Wireshark.
- Feature — Filter by protocol, IP or MAC address and port. By default only packet headers are kept. Captures are stored encrypted, deleted after 7 days, and recorded in the audit log.
- How — `packet_probe.py` captures at the site: a packet socket through the new `capture` service of `compose.connector.yaml` (profile, NET_RAW only, off until `STRATUM_CAPTURE=1` is passed to install.sh), or Embedded Packet Capture on IOS XE over SSH with fixed EXEC commands and cleanup. `packet_captures.py` queues, checks and stores. Guide: docs/packet-capture.md.
- API and data — `GET|POST /packet-captures`, `GET /packet-captures/{id}`, `/file`, `POST /packet-captures/{id}/remove`. Connector slot `capture` and report `capture_sources`; older connectors send neither. Device write `capture`, off by default. `packet_files` is not copied to the onboard fallback database.
- Migrations — **113** (`packet_captures`, `packet_files`, `site_connectors.capture`).
- Checks — Full suite on SQLite (only `test_software_updates.py::test_schedule_checks` fails, on main too at this hour); the connector, switch, access and expiry tests on PostgreSQL. The capture service run in Docker with the compose file's restrictions, capturing real traffic for an unprivileged connector user. The page clicked through in Chromium with a real capture on a network card and a simulated switch, wide and at 390 px. Ruff, `node --check`. Not run: a full image build, the install script on a host, `tests/browser.cjs`, a real switch.
- Next — One capture on a lab Catalyst 9000: check the `buffer dump` and `buffer brief` output and that `show monitor capture` is empty afterwards.
- Watch — Not possible on Windows connector hosts: the service account may not capture. Existing Docker connectors need install.sh run once with `STRATUM_CAPTURE=1`.

## 2026-12-23 · Claude · Connector traffic for Global administrators only

- Branch `claude/connector-traffic-admin` · base `a231468` (main) · tip is the commit adding this entry.
- API and data — `GET /traffic/connectors` needs a Global administrator, 403 for everyone else. The page is `platformAdmin` in `accessible()`, like System log.
- Feature — Administration › Connector traffic is now visible to Global administrators only.
- Migrations — None.
- Checks — On SQLite: connector traffic (new test for organization admin, site admin, read-only and another organization's admin), tenant isolation, organizations, administration, app, history, connectors, deploy and release note tests. Ruff, `node --check`. Chromium with four accounts: menu, direct link and API. Not run: the rest of the suite, PostgreSQL, image build.
- Next — `tests/tenancy.cjs` is out of date on main: it clicks an Organizations menu item and an add-organization form that no longer exist.
- Watch — Organization administrators lose the page too. To give it back to them, change `platform=True` in `api.connector_traffic` and the line in `accessible()`.

## 2026-12-23 · Claude · Lifecycle: end of support, warranties and contracts

- Branch `claude/device-lifecycle` · base `aff9b55` (main), with main `c22014f` merged in. Merged to main with sam's approval (PR 42).
- API and data — `assets.py`: `GET /lifecycle`, `GET|POST /lifecycle/devices/{id}`, `POST /lifecycle/models`, `/lifecycle/contracts`, `/lifecycle/contracts/{id}/remove`, `/lifecycle/import`. Hardware dates in `lifecycle.HARDWARE`, each from the linked vendor notice; dates typed per model win. Warranties and contracts keep the serial number they were entered for; another reported serial shows "Check serial", never covered. Recommendation rules `hardware_ended`, `hardware_security_ended`, `hardware_ending` (also in the weekly report). Alert rule kind `lifecycle`, looked at hourly, state `info` (PagerDuty change event; titled in `mobile.TITLES` for phones).
- Feature — New Administration › Lifecycle page: when the vendor ends support for each model, with a link to the notice, and what loses support or cover in the next 12 months.
- Feature — Enter warranties per device and support contracts that cover many devices, or import them from a CSV file. Stratum says when a device was swapped and its cover needs a check.
- Feature — New alert rule for support, warranties and contracts that are ending. Recommendations and the weekly report list hardware past its end of support.
- Migrations — **108** `device_assets`, `hardware_dates`, `support_contracts`, `contract_devices`. 107 is `claude/meraki-local`.
- Checks — Full pytest on SQLite on the merged code (`test_software_updates.py::test_schedule_checks` fails in the first minutes after midnight UTC, on main too); new `test_assets.py` (58) and the alert, recommendation, tenant isolation and offboard tests on PostgreSQL 16; Ruff; mypy on assets.py; browser run of the page, dialogs, import and device panel on simulated devices, desktop and 390 px. Not run: image build, `tests/browser.cjs`, real devices.
- Next — Compare `latest.model` of real devices with `lifecycle.HARDWARE`. See NEXT.md for what is open.
- Watch — A model that is not listed reads "No date known", never "Supported". Keep it so when extending the table, and copy dates only from vendor pages.

## 2026-12-22 · Claude · Synthetic monitoring from sites

- Branch `claude/synthetic-monitoring` · base `aff9b55` (main) · tip is the commit adding this entry. Merged to main with sam's approval.
- Feature — New Overview › Synthetic monitoring page: site connectors check DNS lookups, websites and APIs, SaaS apps such as Microsoft 365 and Zoom, and call quality from inside each site.
- Feature — See for each check and site whether it works, how fast it is and what went wrong, from a day to a year. Website checks show where the time goes and when the certificate ends.
- Feature — New alert rule for checks that fail twice in a row, stay slow, or have a certificate about to expire.
- How — `synthetic_probe.py` (connector) runs the checks on threads and queues results for a day. `synthetics.py` (hub) decides ok, slow or failed, keeps the state per check and site, and feeds `alerts.evaluate`. Private targets must be in the connector's management networks; loopback and link-local are refused. Guide: docs/synthetic-monitoring.md.
- API and data — `GET /synthetics`, `GET /synthetics/{id}`, `POST /synthetics`, `/run`, `/remove`. Site config key and exchange key `synthetics`; older connectors ignore them. Alert kind `synthetic`, also on phones (`mobile.TITLES`). History kind `synthetics` (180 days, 400 with an external PostgreSQL server). `site_probe.Icmp` takes a packet size and a traffic class.
- Migrations: **110** (`synthetic_checks`, `synthetic_sites`, `synthetic_state`, `synthetic_results`, `synthetic_hours`). 107 is `claude/meraki-local`; 108 is left for a parallel thread.
- Checks — Full suite on SQLite on the merged code (1,762 passed; only `test_software_updates.py::test_schedule_checks` fails, as on main: it schedules 00:00 today and was run just after midnight UTC). Synthetic, alert and phone app tests on PostgreSQL 16 on the code merged with the phone app; before that also the synthetic, alert, failover, history, isolation and offboarding tests on PostgreSQL 16. ruff, `node --check`. The page clicked through in Chromium on a local server with made-up results, wide and at 390 px. `docker compose config`. Not run: image build, `tests/browser.cjs`, helm lint.
- Watch — Not run on a Windows or Docker connector, against a real phone system, or against most listed SaaS hosts. Call quality is measured with ping packets, not a real call.
- Next — Add one check of each kind at a real site.

## 2026-12-22 · Claude · Real device testing and lab checklist

- Branch `claude/device-testing` · base `fae9431` (main) · tip is the commit adding this entry. Merged to main, approved by sam.
- Feature — New Administration › Device testing page: test Stratum against one of your real devices and see which parts it could read. It only reads.
- Feature — See and download what the device sent. Addresses, names, serial numbers and passwords are replaced or removed at the site first.
- Feature — A lab checklist per platform for what a read can't prove, such as a port change, a restart or an alert, with who tried it on which release.
- How — `drivers.RECORDER` is set only while a test runs; HTTP hooks, SSH output and SNMP reads report to `device_capture.Recorder`. `Cleaner` keeps only words known to be harmless and replaces the rest with the same shape, so the parsers still read it. `device_replay.py` and `test_device_replay.py` run the parsers against captures in `tests/compat/captures/`. Guide: docs/device-testing.md.
- API and data — `GET /device-tests`, `POST /devices/{id}/test`, `GET /device-tests/{id}`, `/exchanges/{n}`, `/capture`, `POST /device-tests/{id}/verdict`, `/remove`, `POST /lab-results`, `/lab-results/{id}/remove`. Connector slot `test`; older connectors send none and get no test. Captures are encrypted, kept 30 days and not copied to the onboard fallback database.
- Migrations: **111** (`device_tests`, `device_captures`, `lab_results`). 107, 108 and 110 are left for other threads.
- Checks — Full suite on SQLite after the rebase. Device testing, connectors, tenant isolation, database failover and offboarding on PostgreSQL. All 43 simulated devices of the compatibility matrix are captured and replayed with the same result. ruff on the changed files, `node --check`. The page clicked through in Chromium with simulated replies, wide and at 390 px. Not run: image builds, `tests/browser.cjs`, a Windows MSI build, any real device or connector.
- Watch — No real device has been tested yet: every reply so far came from a simulator. Captures of FortiGate, SNMP devices, UniFi, UPSes and virtual hosts can be read but not replayed. The repository is public, so read a capture before committing it.
- Next — Test one device of each platform and add its capture.

## 2026-12-22 · Claude · Phone app with push alerts

- Branch `claude/mobile-app` · base `88acf93` (main) · tip is the commit adding this entry. Merged to main with sam's approval (PR 41).
- Feature — Stratum has a phone app: open /app on your phone, or scan the QR code under Account, and add it to the Home Screen. It shows what is down and finds devices and ports.
- Feature — Alerts can arrive as notifications on phones. Tick "Phones (Stratum app)" in an alert rule; each phone chooses every alert or only devices and connectors that go down.
- Feature — Acknowledge an alert from the notification or the app, so others see who is on it.
- Feature — Bounce a port or mute a device for 1 or 4 hours from the phone. Uplinks, port channels and links to other switches are refused.
- How — `web_push.py` implements Web Push (RFC 8291, 8188, 8292) with the libraries already in use and sends only to known push services. `mobile.py` holds phones, delivery and acknowledgements; `alerts.py` hands channel `push` to `mobile.deliver`, which checks each account's access at that moment. The bounce is a `port_job` kind (`drivers._port_bounce`) that reconnects and retries until the port is on again; `port_jobs` stores it as `apply` with `{"kind":"bounce"}`, and `approvals.py` can hold it. The service worker caches no network data. Guide: docs/mobile-app.md.
- API and data — `GET /app` and its assets, `GET /mobile/home`, `/mobile/devices/{uid}`, `/mobile/link`, `/mobile/phones`; `POST /mobile/phones`, `/test`, `/remove`, `/mobile/rules`, `/mobile/acknowledge`; `POST /mobile/acknowledge/notification` takes a one-time token instead of a session; `POST /devices/{uid}/port-bounce`. Alert rules accept channel `push`. `security.qr_svg` now scales to its box.
- Migrations: **109** (`push_keys`, `push_phones`, `push_sent`, `alert_acks`, index `alert_events_ref`). 107 is `claude/meraki-local`; 108 is left for a parallel thread.
- Checks — Full suite on SQLite on the merged code (1,642 passed; only `test_connectors.py::test_assignment` fails, as on main before). Phone app, alert channels, port configuration, approvals and deploy tests on PostgreSQL 16. The RFC 8291 test vector. ruff on the changed files, `node --check`. Clicked through in Chromium at phone size with a simulated switch and push service. Not run: image build, `tests/browser.cjs`, helm lint, `docker compose config`, a real phone, push service or switch.
- Watch — The hub needs outbound HTTPS to the push services in the guide, and phones need Stratum on `https://` with a trusted certificate. iPhones get alerts only after Add to Home Screen. Site connectors need this version for a bounce.
- Next — Turn on alerts on one iPhone and one Android phone on the dev server, then bounce a spare access port.

## 2026-12-22 · Claude · DHCP/DNS agent on the same computer as the site connector

- Branch `claude/agent-beside-connector` · base `aff9b55` (main) · tip is the commit adding this entry. Merged to main with sam's approval.
- Feature — The DHCP/DNS agent and the site connector can run on the same Windows computer. Needs Windows installer 0.10.0.
- Feature — The Windows tray icon shows the status of both, and the agent can be removed without uninstalling the connector.
- Fix — Setting up the DHCP/DNS agent on a computer that runs the site connector no longer stops the connector.
- How — Two services in one program: `StratumSiteConnector` (LocalService, `Site`) and `StratumDhcpDnsAgent` (LocalSystem, `Agent`), each ending at once until its role is paired. `site_service.adopt_agent` moves a pairing made by 0.7.0 to 0.9.1. Both MSIs register both services and keep the connector's ports in the registry; the agent MSI adds the firewall rules only where `Site\connection.json` exists. `dhcp_role`: loopback as a fallback address beside a connector, and `Listener` accepts a peer with its own address.
- API and data — Setup codes carry the release signing public key (`k`), which the agent pins. Older agents ignore it. No route changes.
- Migrations: none.
- Checks — Full suite on SQLite (1,472 passed; `test_connectors.py::test_assignment` fails, as recorded on main before). Both MSIs built on Windows; `verify_tray.py` on both, `test_windows_roles.py`, `test_site_firewall.py` and `test_receiver_ports.py` there. ruff, `node --check`. Install trial on a Windows PC against a loopback hub: agent MSI over a paired 0.9.1 connector, both services running and reporting, agent removed alone, an older pairing moved, connector MSI over the agent MSI, clean uninstall. Not run: a real DHCP or DNS server.
- Watch — Installers 0.10.0 are the first with the NetFlow and sFlow firewall rule and with agent 2.1.0's PowerShell fix. One app, so the two MSIs still replace each other (same upgrade code): Windows lists the name of the last one. A connector must run this release before it accepts an agent from an own address outside the management networks.
- Next — Pilot on a Windows DHCP server that also runs the connector. Run the Windows connector workflow when GitHub Actions is back on.

## 2026-12-22 · Claude · Alert channels and maintenance windows

- Branch `claude/alert-channels` · base `979076e` (main) · tip is the commit adding this entry. Merged to main with sam's approval (PR 39), on top of `1cc456a`.
- Feature — Alerts can go to Microsoft Teams, Slack, PagerDuty and your own signed webhook. Add them on the Alerts page for all sites or one site, send a test, and pick them in each rule.
- Feature — PagerDuty incidents open when something goes down and resolve by themselves when it recovers.
- Feature — Maintenance windows mute alerts for sites or single devices, right now, once, weekly or monthly. Anything still down afterwards raises its alert then.
- Feature — Delivery history shows why a delivery failed and which alerts a maintenance window muted.
- How — `alert_channels.py` holds the channels and message formats; a rule names one as `ch:<id>`. `maintenance.py` works out what is muted. In a window `alerts.evaluate` keeps the last state it alerted on in the snapshot, so the comparison afterwards sends only what is still true; `~` keys remember what was already noted as muted. `alerts.js` (new, in the Dockerfile) replaces the page in workflows.js. Guide: docs/alert-channels.md.
- API and data — `GET /alerts` gains `channels`, `maintenance` and `settle`; `POST /alerts/channels`, `/test`, `/remove`; `POST /alerts/maintenance`, `/end`, `/remove`. `alerts.backup` takes `failing` and returns False when muted. `alert_events.outcome` can be `muted`.
- Migrations: **104** (`alert_channels`, `maintenance_windows`, `maintenance_targets`, columns on `alert_events`). 099 to 103, 105 and 106 are left for the other threads.
- Checks — Full suite on SQLite on the merged code. Alert channels, alerts, offboarding, backups, organizations, certificates and mail on PostgreSQL 16. ruff on the changed files, `node --check`. The page clicked through in Chromium on a local server with simulated receivers, wide and at 390 px. Not run: image build, `tests/browser.cjs`, helm lint, `docker compose config`, any real receiver.
- Watch — Nothing was sent to a real Teams, Slack or PagerDuty account. Alerts resume one poll after a window ends. Automation notifications and status webhooks are not muted.
- Next — Try each channel with Send test on the dev server.

## 2026-12-22 · Claude · Flow analysis from NetFlow and sFlow

- Branch `claude/flow-analysis` · base `b869b5e` (main) · tip is the commit adding this entry. Merged to main, approved by sam.
- Feature — New Overview › Flow analysis page: top talkers, applications and conversations on each interface, from an hour to 90 days, with the traffic over time. Click a client or application to see only its traffic.
- Feature — Site connectors can receive NetFlow v5 and v9, IPFIX and sFlow. Turn it on per site on the page, which also shows the commands for Cisco, Arista, Aruba CX, Juniper, FortiGate and MikroTik.
- How — `flow_collector.py` (connector) decodes, scales sampled packets, counts a packet once when a device reports it on both ports, and sends one batch per device every 5 minutes. `flow_analysis.py` (hub) stores 5-minute and hourly sums. `flows.js` reuses the chart of history.js. Guide: docs/flow-analysis.md.
- API and data — `GET /flows`, `GET /flows/summary`, `POST /flows/settings`, `POST /flows/exporters/{id}/remove`. Site config key `flows`, exchange key `flows`; older connectors ignore them. SNMP ports gain `if_index`. History kind `flows` (30 days, 90 with an external PostgreSQL server). Events 1750 and 1751. Docker: `CONNECTOR_FLOW_PUBLISHED`, `FLOW_NETFLOW_PUBLISH`, `FLOW_SFLOW_PUBLISH`; `site-firewall.sh` also allows those ports. `site_receiver.firewall_allows` accepts a Windows rule that names the port but no program.
- Migrations: **101** (`flow_sites`, `flow_receivers`, `flow_exporters`, `flow_interfaces`, `flow_usage`).
- Checks — Full suite on SQLite after the rebase. Flow, history, connector, tenancy and firewall log tests on PostgreSQL (120 passed). ruff on the changed files, `node --check`, `docker compose config`. Page clicked through in Chromium with made-up data, wide and at 390 px. Not run: image builds, `tests/browser.cjs`, a Windows MSI build, any real device or connector.
- Watch — Docker connectors need `sudo sh /opt/stratum-site/install.sh` once for the ports. Windows connectors need a firewall rule (the page shows the command) until an MSI with the new rule is built. The vendor commands come from documentation and were not run.
- Next — Try a real FortiGate and a Catalyst or Nexus.

## 2026-12-22 · Claude · IP addresses: subnets, DHCP scope use and conflicts

- Branch `claude/ipam` · rebased on main · tip is the commit adding this entry. Merge to main approved by sam.
- Feature — New Network › IP addresses page: every subnet at a site with its VLAN, gateway, how full it is and the next free static address.
- Feature — See how full each Windows DHCP scope is, now and over the last week, month or year, with exclusions, reservations and lease time.
- Feature — Stratum finds IP address conflicts: two devices with one address, a lease used by another device, addresses the DHCP server marked bad, and static addresses inside a DHCP range.
- Feature — Note what an address is for, add subnets of your own and download a subnet's addresses as CSV.
- Feature — Two new alert rules: DHCP scope almost full and IP address conflict.
- Fix — The DHCP/DNS agent's PowerShell scripts now end with an empty line. Without it PowerShell could run nothing and the agent reported no leases.
- How — `ipam.py` (new, in the Dockerfile) takes scopes in `client_identity.ingest` and compares every 5 minutes in the poll worker (`ipam.worker`). `dhcp_role.py` 2.1.0 sends a scope only when it changed and everything once an hour. `ipam.js` draws the page. Guide: docs/ipam.md.
- API and data — `GET /ipam`, `/ipam/usage`, `/ipam/subnets/{id}`; `POST /ipam/subnets`, `/ipam/subnets/{id}/remove`, `/ipam/addresses`, `/ipam/conflicts`. Alert kinds `scope` and `address`. History kind `scopes`. Agent reports gain `details` and `complete`; older agents keep working without scopes.
- Migrations: 102 (`dhcp_scopes`, `dhcp_usage`, `ipam_subnets`, `ipam_addresses`, `ip_sightings`, `ip_conflicts`).
- Checks — Full suite on SQLite (1,478 passed; re-run of the overlapping files after the last merge of main). IP addresses, DHCP/DNS agent, alerts, history, failover and tenant isolation on PostgreSQL. ruff, `node --check`, `docker compose config`. The agent's script in PowerShell 7 with a simulated DhcpServer module. The page clicked through in Chromium with simulated data, wide and at 390 px, dark and light. `tests/browser.cjs` stops at `#console-key` here and the same way on main. Not run: image build, helm lint, Windows PowerShell 5.1, a real DHCP server.
- Watch — An agent sends scopes only after it updated itself through its connector. An address behind HSRP, VRRP or GLBP is not compared. Overlapping subnets in different VRFs of one site show as one.
- Next — Run the agent on sam's Windows DHCP server and compare the scope figures with the DHCP console.

## 2026-12-22 · Claude · Weekly PDF reports per organization

- Branch `claude/scheduled-reports` · base `f667738` (main) · tip is the commit adding this entry. Merge to main approved by sam (PR 40).
- Feature — Overview › Reports makes a PDF for each organization every week, with uptime, capacity and risks compared with the week before. Choose the day, the hour, the time zone and who gets it by email.
- Feature — Make a report now, download earlier reports, and email one again from the same page. Settings › History sets how long reports are kept.
- How — `reports.py` (schedule, queue, data, worker), `report_layout.py` (pages), `pdf.py` (small PDF writer with the standard Helvetica font, no new dependency), `reports.js`. All new modules are in the Dockerfile. Reports read stored history, pings, issues, recommendations and CVE matches only; no device is contacted. A part that cannot be read is named in the report. `mail.deliver` takes `attachments` (2 MB). Guide: docs/reports.md.
- API and data — `GET /reports`, `POST /reports`, `POST /reports/schedule`, `GET /reports/{id}/pdf`, `POST /reports/{id}/email`, for administrators of the whole organization. Events 1520 to 1523. History kind `reports` (400 days, 1,830 with an external PostgreSQL server). PDFs are encrypted and not copied to the onboard fallback.
- Migrations: 106 (`report_schedules`, `reports`, `report_files`). 101, 102 and 104 are left to features built in parallel. Next free 107.
- Checks — Full suite on SQLite after combining with compliance (1,455 passed) and with change approvals (1,468 passed). After adding the audit log and firmware rollouts, the affected test files on SQLite and PostgreSQL 16. Before that, `test_reports.py`, `test_app.py`, `test_mail.py`, `test_history.py`, `test_database_failover.py`, `test_deploy.py` on PostgreSQL 16. ruff and mypy on the new modules, `node --check`. The page with a real worker in Chromium, wide and at 390 px, with simulated data. Not run: the full suite on PostgreSQL, image build, helm lint, `tests/browser.cjs`, a real mailbox.
- Watch — Helvetica has Western European letters only; other scripts print as question marks. The time to make a report was measured with 10 devices (0.2 s), not on a large fleet.
- Next — Send one report through a real Google or Microsoft mailbox.

## 2026-12-22 · Claude · Firmware rollouts by site

- Branch `claude/firmware-rollouts` · base `8f69fc1` (main) · tip is the commit adding this entry. Merge to main approved by sam.
- Feature — Firmware › New rollout upgrades the Catalyst 9000 switches of a site in waves: a pilot first, then the edge, then the switches that carry others. The image is copied ahead of the maintenance window.
- Feature — After each reload Stratum checks that the switch has its links back before it keeps the new release. A switch that lost its uplink goes back to the old release, and the rollout pauses.
- Feature — Pause, resume, leave out or retry a switch, and roll a whole rollout back to the release the switches ran before.
- Feature — A CVE patching plan has Upgrade these switches, which opens a rollout with them chosen. The dialog shows how many CVEs an uploaded release clears.
- Fix — Copying a software image to one switch no longer delays the commit of another switch that is waiting on its automatic rollback timer.
- How — `firmware_rollouts.advance` runs in `schedule_worker` every 20 seconds and releases one wave of `firmware_jobs` at a time; `software_updates.py` still runs every step. A released job stores a `baseline` (ports up, links to infrastructure); `_settled` compares it before the commit and sends `install abort` (`drivers.xe_abort`, Cisco-IOS-XE-install-rpc) after 10 minutes. The central worker has one lane for copies and one for all other steps; at a site no copy starts while a switch reloads. Guide: docs/firmware-rollouts.md.
- API and data — `GET`, `POST /software/rollouts`, `POST /software/rollouts/review`, `POST /software/rollouts/{id}/pause|resume|retry|skip|cancel|rollback`. Update tasks gain `rollout`, `wave`, `released`, `acked`, `fault` and the states `aborting` and `reverting`. `/cves` gains `upgrading`.
- Migrations: 100 (`firmware_rollouts`, columns on `firmware_jobs`). 101 to 104 are left for the work running in parallel. Next free 106.
- Checks — Full suite on SQLite (1,478 passed, 38 skipped) on `e3be6fa`, then the affected files again on top of the audit log work (122 passed). Rollouts, software updates and CVEs on PostgreSQL (46 passed). ruff on the changed files, `node --check`, mypy adds no finding over main. Clicked through in Chromium with simulated switches, wide and at 390 px: plan from a CVE, waves, a lost uplink, pause, resume, cancel, rollback. Not run: image build, `tests/browser.cjs`, a real switch, a real connector.
- Watch — Install mode Catalyst 9000 only, stacks untried. A connector that has not updated itself does not know the abort step; the switch's auto-abort timer does it then. Rolling back after the commit needs the old image uploaded. Uses the Scheduled software updates device write, off by default.
- Next — Try one spare Catalyst 9200 for real: a normal rollout, then one with its uplink shut to see `install abort`. Then a site behind a connector.

## 2026-12-22 · Claude · Searchable audit log

- Branch `claude/audit-log` · base `168a999` (main) · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — Change log is now Audit log. Search it, filter by person, kind of activity, site and time, and open an entry to see the values before and after.
- Feature — Every audit entry now records the address it came from and a reference that also finds it in the System log.
- Feature — Download the audit entries you filtered as a CSV file.
- Feature — Sign-ins show their method, and single sign-on refusals show the reason.
- Feature — When someone's Okta, Microsoft or other identity provider groups change their access, the audit log shows it before and after. Changes to group mappings are listed too.
- Feature — Organization administrators can see the sign-ins of the people in their organization.
- Feature — Settings › History sets how long the audit log is kept, from 1 to 10 years. Entries older than 5 years are now deleted unless you change it.
- API and data — `GET /audit/search`, `GET /audit/options`, `POST /audit/export`; `GET /audit` is unchanged. `tenancy.audit` takes `detail`; `tenancy.changes(before, after)` builds it without secrets. `events.client` holds the request's address. History kind `audit`.
- Migrations: 103 (`audit.ip`, `audit.request_id`, index `audit_actor`). 099 to 102 are left to sibling threads.
- Checks — Full suite on SQLite (1,424 passed, 38 skipped). Audit log, single sign-on, history, administration and alerts on PostgreSQL 16. ruff (one older finding in test_mail.py) and `node --check` on the changed files. The page clicked through in Chromium on a local server, wide and at 390 px. Not run: image build, `tests/browser.cjs`, helm lint, a real identity provider.
- Next — Before and after values for automations, mail, log destinations and threat feeds. SAML and OpenID Connect sign-in for Entra ID and Okta already existed (docs/sso.md); it still needs a real tenant.
- Watch — New actions fall in Settings unless `audit_log.CATEGORIES` knows their words. app.js no longer loads the audit list with the inventory.

## 2026-12-22 · Claude · Change approvals

- Branch `claude/change-approvals` · base `168a999` (main) · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — Configuration › Approvals: port changes, FortiGate VLANs, ChangeGuard and vPC deployments and configure-mode consoles can wait until a second administrator approves them. Off until you turn it on for an organization.
- Feature — Approvers see who asked, why, what changes and the configuration lines. Nobody can approve their own change, and turning approvals off needs a second administrator too.
- How — `approvals.py` stores the change encrypted with a fingerprint. Port and VLAN requests are queued on approval (`port_config.send_approved`; `advance` in `next_job` sends the ones that waited for a busy switch). ChangeGuard and vPC are started by the requester, because of their 60 second timer; the plan is built again and compared without its poll times. `gateway.issue` and `gateway.authorize` hold configure mode to the approved window. Guide: docs/approvals.md.
- API and data — `GET /approvals`, `GET /approvals/summary`, `POST /approvals/policy`, `POST /approvals/{id}/approve|reject|cancel|start`, `POST /devices/{id}/console-approval`. While approvals are on, `POST .../port-config`, `.../switch-vlans`, `/changeguard` and `/vpc/stage` answer with `asked` instead of a job. `GET /devices/{id}/access` gains `approval`. `stratumctl approvals-off ORG`.
- Migrations: 105 (`approval_policies`, `change_requests`). 100 to 104 are left for the work running in parallel.
- Checks — Full suite on SQLite (1,425 passed, 1 asset-list test fixed and re-run) before combining with the compliance work, then 12 affected test files on the combined tree (248 passed), approvals and console setup on PostgreSQL 16 (35 passed), ruff, `node --check`, port and console requests clicked through in Chromium with two accounts and at 390 px. Not run: image build, `tests/browser.cjs`, helm lint, the ChangeGuard and vPC start buttons in a browser, several ports at once in a browser, any real device.
- Watch — New code that writes configuration to a device must call `approvals.required` and `approvals.ask`. Save to startup, restarts, software updates and UniFi restarts and PoE power-cycles are not held.
- Next — Tell approvers by email or chat once the alert channels work is merged.

## 2026-12-22 · Claude · Configuration compliance with baselines

- Branch `claude/config-compliance` · base `979076e` (main) · tip is the commit adding this entry. Not merged: waits for sam's approval.
- Feature — Compliance now works with baselines: say which NTP, syslog and DNS servers, access rules, banner and SNMP settings devices should have, for all sites or some, and see every device that differs.
- Feature — Drift is flagged when a configuration change breaks a baseline, with the time of the change, and a new alert rule tells you.
- Feature — Add your own lines that must or must not be in a configuration, also under every matching interface.
- Feature — Start a baseline from the security basics or from a device you trust.
- Feature — A device's page shows what was found and, for most checks on Cisco, Arista and Aruba switches, the lines that fix it, for you to review and paste. Accept an exception with a reason, or download the list as CSV.
- Fix — SNMPv3 passwords in Aruba AOS-CX configurations are removed from backups, including those already stored whenever they are shown or used.
- Fix — NTP servers that use a key number are kept in backups.
- How — `compliance_checks.py` is pure: text in, pass, fail, unknown or na out. `backups.record` calls `compliance.captured` with the text before and after, so only a device change counts as drift. `compliance_results` holds outcomes without configuration text; `GET /compliance` redoes stale ones for 2 seconds per request and reports the rest as pending. Raise `compliance_checks.ENGINE` when a check changes its mind.
- API and data — `GET /compliance` has a new shape; `POST /compliance` is replaced by `POST /compliance/baselines`, `/compliance/baselines/{id}/remove`, `GET /devices/{id}/compliance`, `/suggestion`, `POST .../exceptions`. Alert kind `compliance`. Event 1506.
- Migrations: 099 (`baselines`, `baseline_sites`, `compliance_results`, `compliance_exceptions`; `config_policies` becomes one baseline per site and is dropped). Next free 100.
- Checks — Full suite on SQLite (1,440 passed; `test_connectors.py::test_assignment` fails, as recorded on main before). Compliance, backups, alerts, tables and offboarding on PostgreSQL 16 (76 passed). ruff, `node --check`. The page clicked through in Chromium with simulated devices, wide and at 390 px. `tests/browser.cjs` stops at `#console-key` (line 330), before Compliance, and stops there on main too. Not run: image build, helm lint, any real device.
- Watch — Site templates were loose word matches; the same checks are stricter now, so a site may fail after the upgrade. Defaults for Cisco Business, AOS-S idle timeout and FortiOS were not confirmed against vendor pages. A connector must update before keyed NTP servers appear in its backups.
- Next — Compare outcomes with real devices of each platform.

## 2026-12-22 · Claude · Upgrade no longer ends with questions

- Branch `claude/quiet-upgrade` · base `eff96e9` (main) · tip is the commit adding this entry.
- Fix — Upgrading from the command line no longer stops at the end to ask about management networks or other optional settings.
- Fix — Restarting a stopped connector hub keeps its extra addresses.
- How — `stratumctl upgrade` no longer runs `setup_cmd`; in a terminal it only restarts a configured hub that is down (`restart_hub`). `setup` asks for the connector address only: networks are allowed when a platform administrator saves a site, and the updater has `updates on`, which Settings › Updates shows when it is off. `doctor` passes on an empty `MANAGEMENT_CIDRS` outside fleet and failover, where it is still required.
- API and data: none. Migrations: none.
- Checks — `test_deploy.py`, `test_connector_setup.py`, `test_updater.py` on SQLite; `sh -n`, `dash -n`, `node --check app.js`. Not run: the rest of the suite, a real Docker upgrade.
- Watch — The first `upgrade` onto this version still runs the old script, so the question shows one last time.
- Next — Nothing.

## 2026-12-22 · Claude · Config backups reviewed and rebuilt

- Branch `claude/config-backups` · base `7ba6ce2` (main) · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — Config backups now opens with every device at the site: which ones are backed up, which are failing and why, and what changed in the last 7 days.
- Feature — Set one backup schedule for a whole site or all sites. Devices you add later follow it.
- Feature — What changed shows each configuration change with the unchanged parts folded. Versions can be searched, downloaded, given a note and kept for good.
- Feature — Go back to this writes the lines that return a Cisco NX-OS, IOS or Business, Arista or Aruba switch to an earlier version, for you to review and paste.
- Feature — FortiGate configurations can be backed up, including the FortiSwitches and FortiAPs they manage. The API token needs read and write access to System.
- Feature — A device that reports a configuration change over syslog or SNMP traps is backed up about a minute later.
- Feature — A new alert rule tells you when a device's backups keep failing and when they work again.
- Fix — A failed backup is tried again after 5 minutes instead of waiting for the next scheduled time, which could be a week.
- Fix — Backups at sites with a connector no longer fail or get lost when they become due while the device is being polled.
- Fix — Recommendations no longer call a backup old because the configuration has not changed, and now notice backups that fail.
- Fix — SNMP communities in snmp-server host lines and logins inside URLs are removed from backups, including those already stored whenever they are shown or used.
- Fix — Large switch stacks no longer exceed the backup size and time limits.
- How — `backup_jobs.asked` marks the poll that carries a backup, so results of other polls are ignored. `config_reader.capture` returns a fixed reason code in `_config_error`. All readers of stored versions go through `backups.text_of`, which redacts again. A version that differs only by better redaction is updated in place. `config_restore.py` (new, in the Dockerfile) writes the plans; `config_backups.js` replaces the page in workflows.js. Guide: docs/config-backups.md.
- API and data — `GET /backups`, `POST /backups/policy`, `POST /backups/devices`, `GET .../backups/{version}/restore`, `POST .../note`, `context` on `/comparison`. `POST /devices/{id}/backups` takes `follow`, and without `hours` keeps the schedule. Alert kind `backup`. History kind `configs` (5 years; the newest 10 and kept versions stay).
- Migrations: 098 (`backup_policies`, `version_details`, columns on `backup_jobs`). Next free 099.
- Checks — Full suite on SQLite (1,412 passed; `test_connectors.py::test_assignment` fails the same way on main here). Backups, alerts, history, automations and config save on PostgreSQL 16 (67 passed). ruff on the changed files, `node --check`, `docker compose config`. The page clicked through in Chromium on a local server with simulated devices, wide and at 390 px. Not run: image build, `tests/browser.cjs`, helm lint, any real device or connector.
- Watch — A connector must update itself before it sends reasons, FortiGate files and the larger limits; until then failures there read as unreadable. Password-only changes do not make a new version. FortiGate reads and restore plans were not tried on hardware. A poll that carries a backup has a 150 second lease.
- Next — Back up sam's FortiGate and Catalyst 9200 for real. CLI text for IOS XE over the confirmed SSH key would allow restore plans there. ArubaOS 8 has a `show running-config` call that could be added.

## 2026-12-22 · Claude · Account at the top left and an account page

- Branch `claude/account-settings` · base `c64c3d8` (main) · tip is the commit adding this entry. Merge to main approved by sam.
- Feature — Your picture and name are now at the top left, under the logo, with Account and Log out buttons.
- Feature — New Your account page: profile picture, display name, color theme, two-step sign-in, password and sessions in one place.
- How — `account.js` (new, in the Dockerfile) holds the picture editor and account forms that were in app.js, and the `account` page. The `#account` dialog stays only for sign-ins that must set up two-step sign-in first. The page is not redrawn by refreshes, so typed text stays, and is cleared on leaving.
- API and data: `POST /account/profile {display_name}`; `display_name` in `/inventory`; `display_name`, `email` and `sessions` in `/account`. People cannot change their own email: the invite form is prefilled from it.
- Migrations: none.
- Checks — Full suite on SQLite; ruff; node --check; browser run on a local server (page, picture, name, refresh while typing, wrong password, two-step sign-in and cancel, compact, 390 px, light theme, Log out, required two-step dialog). Not run: image build, `tests/browser.cjs`, a single sign-on account in the browser.

## 2026-12-22 · Claude · Connector keys in the TPM, overlap window and old-certificate warning

- Branch `claude/connector-key-protection` · base `45a5c5d` (main) · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — Site connectors keep their private key where it cannot be copied: in the computer's TPM on Windows, Linux and Docker, or in Windows key storage with export blocked when there is no TPM. Sites → Connectors shows where each connector keeps its key.
- Feature — Connectors you already paired move their key into protected storage by themselves within minutes of updating. Nobody has to pair a site again.
- Feature — After the weekly certificate rotation, the previous certificate keeps working for 24 hours, so a connector restored from a snapshot reconnects and rotates again. After that it is refused, and Stratum warns on the connector and on Health if anyone presents an old certificate.
- Fix — A connector that loses power right after rotating its certificate no longer risks losing the new key: it is written to disk before it is used.
- How — `connector_keys.py` (new, site side) picks the store: TPM 2.0 through `tpm2-tools` on Linux (`fixedtpm|fixedparent|sensitivedataorigin`, only a wrapped blob on disk), CNG through ctypes on Windows (Platform Crypto Provider, then the software provider with export policy 0), else a PEM file. A protected key leaves a `STRATUM KEY REFERENCE` in `key.pem` and signs through the store. Such a key cannot be a TLS client certificate, so on the direct hub port the site checks the hub by TLS and proves its key in the tunnel's signed channel (`connector_hub.unproven`, `channel_session`); install-file downloads use the signed request there too. Pairing still writes a file key; the hub asks a connector that reports `store=file` and a better `best` to rotate at once (once a day at most). Details and limits: [docs/connector-security.md](docs/connector-security.md#key-protection).
- API and data — `/connectors` entries gain `key` (`store`, `hardware`, `protected`, `moving`, `retired_used`). The connector's `identity` report gains `store` and `best`. Hub setting `CONNECTOR_OVERLAP_HOURS` (24; 0 to 168). Connector setting `CONNECTOR_KEY_STORE=file`. Docker: `TPM_DEVICE`, `TPM_TARGET`, `TPM_GID` in the site's `.env`, written by `install.sh`; `STRATUM_SITE_TPM=0` opts out. Events 1622 `connector.certificate.retired_used`, 1623 `connector.key.protected`. Release module list gains `connector_keys` (launcher API 2; API 1 launchers keep file keys).
- Migrations: 097 (`site_connectors.previous_certificate`, `previous_until`, `key_store`, `key_best`, `retired_used`, `key_move_asked`). Next free 098.
- Checks — `test_connector_keys.py` (13 tests): the store module, a real TPM through swtpm and tpm2-tools 5.6 (create, sign, reload, a copied reference refused by a second TPM, pair then move into the TPM through the tunnel), a paired site moving to a protected key on the direct port with downloads, rotation and revocation, the overlap window, retired-certificate recording, unproven sites refused. Those plus `test_connector_rotation.py`, `test_connectors.py`, `test_tunnel.py` and `test_site_install.py` on SQLite and PostgreSQL 16. Full suite on SQLite before the rebase: 1,368 passed; `test_connectors.py::test_assignment` fails the same way on main in this environment. `CngKey` was run on sam's Windows 11 PC with a real TPM (create, sign, reload, request, every private export refused, delete). ruff, `node --check`, `docker compose config`. Not run: the connector image build (no Debian mirror from here), a Docker connector with a real `/dev/tpmrm0`, the Windows service account (`LocalService`) creating its key, the Windows MSI build.
- Watch — The store is what the connector reports; there is no TPM attestation. Windows' software provider still handed out its `OpaqueTransport` blob with export policy 0 on sam's PC, so that store is described as software protection, never as non-exportable. A TPM key ties the connector to that computer: a cleared TPM or a moved disk needs a new setup code. The TPM provider refuses `NCryptDeleteKey` with the silent flag; `_Ncrypt.delete` retries without it. A Docker connector installed earlier needs `sudo sh /opt/stratum-site/install.sh` once for the device and `tpm2-tools`. An earlier version of the swtpm tests used TCP ports and failed once while two test runs overlapped; they use Unix sockets now.
- Next — Watch the first real connectors move (Sites → Connectors, key line) on the Windows service and on a Docker host with a TPM. Pair straight into the TPM where the installer and the service are the same account. TPM attestation of the reported store. CA rollover is still not implemented.

## 2026-12-22 · Claude · History over months and years

- Branch `claude/long-history` · base `2b5777d` (main) · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — Overview › History shows the busiest ports, how every device did and the clients with the most traffic at a site, over 24 hours to 5 years or any such period in the past. Click a port, device or client for its chart, and save what you see as CSV.
- Feature — Traffic, processor, memory, clients and availability are now kept per 5 minutes, hour and day, for up to 10 years. Polls still stored from before the update are added once.
- Feature — Settings › History sets how long each of 12 kinds of history is kept and shows the oldest record and the size on PostgreSQL. With an external PostgreSQL server the default times are longer.
- Feature — A selected port on a device page has a traffic chart for up to a year. Polling activity, WAN links, Internet, virtual machines, issues, top talkers, connector traffic, firewall logs, syslog and Wi-Fi signal offer longer periods.
- How — `poll.store_sample` and `virtual.record` feed `history.py`, one row per device and step; `poll.long_history_worker` adds rows into hours and days every 15 minutes and prunes. An hour or day is always worked out again from all its rows. See [docs/history.md](docs/history.md).
- API and data — `GET /history/interfaces|devices|clients|client`, `GET /devices/{id}/long-history` and `/port`, `GET` and `POST /settings/history` (platform administrators, audited). `/activity`, `/issues`, `/talkers`, `/wan`, `/internet`, `/virtual/traffic` and `/traffic/connectors` take longer periods.
- Migrations: **096** (`history`, `client_traffic`, `client_names`, `history_settings`, `history_progress`). Next free 097.
- Checks — Full suite on SQLite with Hyper-V merged (1,387 passed); test_history.py and 13 affected test files on PostgreSQL 16 (225 passed); ruff; `node --check`. Pages clicked through in Chromium on a local server with two years of synthetic history, wide and at 390 px. Not run: image build, `tests/browser.cjs`, a large live fleet.
- Watch — A console value wins over `STRATUM_SAMPLE_DAYS`, `STRATUM_SYSLOG_DAYS`, `STRATUM_FIREWALL_DAYS` and `STRATUM_EVENT_DAYS`. New history tables belong in `history.KINDS`, `offboard.purge` and `dbfailover.HISTORY`. Most switch drivers other than IOS XE report no port rates, so they have no port traffic.
- Next — Read port rates on NX-OS, EOS and AOS-CX, and check the table sizes on sam's database after a week.

## 2026-12-22 · Claude · Microsoft Hyper-V hosts: virtual switches, machines and their traffic

- Branch `claude/hyperv-hosts` · base `1ffdf57` (main) · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — Microsoft Hyper-V hosts are supported, on Windows Server 2016 or later. See each host's external, internal and private virtual switches, the VLANs and virtual machines on them, and the physical adapters they leave by.
- Feature — See the traffic out of and into every network adapter of each Hyper-V virtual machine, now and over 1 hour, 24 hours or 7 days. The machines also appear in Clients and the network diagram.
- Feature — Add Hyper-V hosts with Add device › Virtualization host › Microsoft. Nothing is installed on the host, and a guide has the PowerShell commands that prepare it.
- How — `drivers.HypervHost` sends WS-Management Enumerate and Pull with fixed WQL queries over HTTPS 5986 and returns the `_esxi` report with byte `counters`, like Proxmox. `drivers.NtlmAuth` is a small NTLMv2 client (integrity code, channel binding to the pinned certificate, one sign-in per poll so a wrong password does not lock the account); `md4` is there because OpenSSL 3 dropped it. No new package, so connectors get it with their normal update. Guide: docs/hyper-v.md.
- API and data — no new endpoints. Platform value `hyperv`.
- Migrations — **095**: the `hyperv` platform. Next free 096.
- Checks — Full suite on SQLite (1,376 passed; the one failure was a chance match in `test_hyperv.py` that is fixed, and that file passes); `test_hyperv.py` on PostgreSQL 16; ruff; `node --check`. The sign-in was accepted by pyspnego, an independent NTLM implementation, over TLS with a local and a domain account. In Chrome with simulated ESXi and Hyper-V hosts: Virtual hosts, one machine, Add device, Clients and the network diagram at 1500 px, one machine and Clients also at 390 px. Not run: a real host, `tests/browser.cjs`, image build, the frozen Windows connector.
- Next — Poll a real Hyper-V host with a local and a domain account.
- Watch — Not run against a real Hyper-V host. The Hyper-V Administrators group can also change virtual machines, so use a separate account. Traffic appears from the second poll.

## 2026-12-22 · Claude · Proxmox VE hosts: bridges, SDN, guests and their traffic

- Branch `claude/proxmox-hosts` · base `811c6ec` (main) · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — Proxmox VE hosts are supported. See each host's Linux and Open vSwitch bridges, VLANs and SDN zones, the virtual machines and containers on them, and the physical adapters they leave by.
- Feature — See the traffic out of and into every network adapter of each Proxmox virtual machine and container, now and over 1 hour, 24 hours or 7 days.
- Feature — Add Proxmox hosts with Add device › Virtualization host. An API token with the PVEAuditor role is enough.
- Feature — Infrastructure › VMware ESXi is now called Virtual hosts, and shows ESXi and Proxmox hosts together.
- How — `drivers.ProxmoxHost` reads the REST API on port 8006 with fixed GETs and returns the `_esxi` report of ESXi hosts. It sends byte `counters` instead of `series`; `virtual.settle` makes the rates from two polls before the result is saved. Every platform with the registry role `host` is served by `virtual.py`; vendor wording is in `words` at the top of virtual.js. Guide: docs/proxmox.md.
- API and data — `GET /virtual` hosts gain `platform`; the report gains optional `cluster` and, per switch, `detail`. Migration **094**: the `proxmox` platform. 095 is reserved for Hyper-V.
- Checks — Full suite on SQLite (1,367 passed); storage and rate tests of `test_proxmox.py` and `test_esxi.py` on PostgreSQL 16; ruff; `node --check`; Chrome on a local server with a simulated Proxmox VE node beside a simulated ESXi host: Virtual hosts, one machine, Add device, the device panel, Clients and the network diagram, wide and at 390 px. Requests were written from the published pve-manager 9.3, qemu-server, pve-container and pve-network source. Not run: `tests/browser.cjs`, a real node, a real connector.
- Watch — Not run against a real Proxmox VE node. The names `_esxi`, `latest.esxi` and `esxi_*` now mean any virtualization host.

## 2026-12-22 · Claude · Virtual machines in Clients and the network diagram

- Branch `claude/esxi-clients-diagram` · base main · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — Network › Clients lists running virtual machines with their own Virtual icon, showing the host, virtual switch, port group and VLAN each one uses.
- Feature — The network diagram draws the virtual switches of each virtual host and the machines on them, with live traffic. Turn it on or off with Virtual above the diagram.
- How — Browser only, from `GET /virtual`: `virtualView.hosts()` reads once per poll for both pages; siteclients.js adds one row per connected adapter of a running machine and drops the wired sighting of the same MAC; diagram.js `topoVirtual` draws one tile per host. Hosts are found with `isHost(d)`, so other platforms with the role `host` work unchanged.
- API and data — no new endpoints. Saved diagram positions accept `vs:<device id>`.
- Migrations — none.
- Checks — Full suite on SQLite; `test_diagrams.py` and `test_esxi.py` on PostgreSQL; ruff; `node --check`; Chrome on a local server with simulated hosts: both pages, client details, layers on and off, moving and saving a tile, a viewer account, wide and at 390 px. Not run: `tests/browser.cjs`, a real ESXi host.
- Watch — The link from a host to its physical switch needs CDP on the vSwitch, or a link added by hand. A machine leaves Clients while its host does not report.

## 2026-12-22 · Claude · Getting started guide for new administrators

- Branch `claude/getting-started` · base `4699238` (main) · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — Overview › Getting started walks a new administrator through setup: management networks, sites, site connectors, the first device, alerts, configuration backups, device logs, the team and two-step sign-in. It ticks off each step when it is really done, shows how many are left, and opens by itself after sign-in until the first device is added.
- Feature — Steps you do not need can be marked as not needed, and the guide can be hidden from the menu. Search the console for "Getting started" to open it again.
- How — `setup_guide.py` derives each step from the organization's own tables; `setup_guide.js` holds the words, opens the existing forms and draws the strip on pages the guide links to. `app.js applyRoute` lands on `setup` instead of the empty dashboard. Guide: docs/getting-started.md.
- API and data — `GET`, `POST /setup-guide` (organization administrators); `/inventory` gains `guide_hidden`. Migration **093**: `setup_guides` (skipped steps and the hidden flag per organization). Next free 094.
- Checks — Full suite on SQLite (1,357 passed); `test_setup_guide.py` on PostgreSQL 16; ruff; `node --check`. The guide was clicked through in Chromium on a local server, from an empty installation to finished, wide and at 390 px. Not run: image build, pairing a real connector, connecting a real mailbox.
- Watch — A new setup area should get a step in both files. `tests/browser.cjs` stops at the Cisco platform count in Add device (expects 3, main has 4), before this change's later pages; its new guide check passes.

## 2026-12-22 · Claude · FortiSwitches and FortiAPs managed by a FortiGate

- Branch `claude/fortigate-managed` · base `f59ebec` (main) · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — FortiSwitches managed by a FortiGate are supported. Give the FortiGate a REST API token (Edit on its page) and each FortiSwitch appears as its own device with ports, VLANs, PoE, traffic, clients and cabling.
- Feature — Configure FortiSwitch ports like any other switch: description, on or off, access or trunk, VLANs, PoE, edge port, BPDU guard, speed and duplex, one port or several at once. The new VLANs button on a FortiSwitch lists its VLANs and creates new ones.
- Feature — FortiAPs managed by a FortiGate appear on the Wireless pages with their radios, SSIDs and clients.
- How — `drivers.FortiFabric` reads the FortiOS REST API beside the SNMP poll of the FortiGate; `fortinet.sync` (from `poll.record`) keeps one child device per FortiSwitch (`fortiswitch`) and one per wireless controller (`fortiap`). Port jobs of a child go to its FortiGate with the FortiGate's login and the switch serial (`port_config.next_job`, `drivers._PortForti`). See [docs/fortinet.md](docs/fortinet.md).
- API and data — `GET` and `POST /devices/{id}/switch-vlans`; poll results carry `_forti` (contract in remote_results.py), `fortinet` counts and `api_read.devices`. Platforms `fortiswitch` and `fortiap`.
- Migrations: 092 (two `device_platforms` rows). Next free 093.
- Checks — `test_fortinet.py` (14 tests against a simulated FortiGate: poll shapes with and without VDOM access and before 7.4, children, rates, port read, change, refusal and restore, VLAN creation, connector exchange) on SQLite and PostgreSQL. Full suite on SQLite (before the last rebase): 1,282 passed; `test_connectors.py::test_assignment` fails the same way on main with the httpx2 log records of this environment. ruff, `node --check`, `tests/switch_face.cjs`, and a browser run on a local server (create a VLAN, move a port to it, FortiAP page). `tests/browser.cjs` stops at the same step as on main.
- Watch — Not tried on a real FortiGate. The token's profile needs WiFi & Switch (read, or read/write to configure) besides Network. Site connectors read the new devices once they have updated to this release. Voice VLAN and storm control are FortiGate policies and are not offered.
- Next — Check one poll, one port change and one new VLAN on a real FortiGate with FortiLink.

## 2026-12-22 · Claude · Cisco Business switches

- Branch `claude/cisco-cbs` · base `49ab029` (main) · tip is the commit adding this entry. Merge to main approved by sam.
- Feature — Cisco Business 250 and 350 switches (CBS250, CBS350): add them under Add device, Cisco. Stratum shows their ports on a matching switch face, VLANs, neighbors and connected devices, backs up the configuration, saves to startup and configures ports.
- Feature — Cisco Business 220 switches (CBS220) can be added over SNMP, read only, with their own switch face.
- How — New platform `cbs`: an interactive SSH shell (these switches take no SSH exec), fixed show commands, `BusinessShell` and `CiscoBusiness` in drivers.py. The SSH host key is confirmed once like a self-signed certificate: the same `;pin=` field, fingerprint report and `/devices/{id}/certificate` call, worded as an SSH key. No password is sent before that. Port features: description, on/off, access/trunk and VLANs, edge port, PoE, storm control. On `-4X` models the 10G uplinks are drawn as their own group, since they count from 1 again.
- API and data — platform value `cbs`; no new endpoints. `switch_models.js` gained 23 Cisco Business models, inserted without regenerating the other vendors.
- Migrations: 091 adds `cbs` to `device_platforms`. Next free 092.
- Checks — Full suite on SQLite: 1289 passed (an earlier run failed once by chance: `test_workflows.py::test_guard` looks for `Gi2` in random ciphertext); test_cbs.py speaks real SSH to a simulated CBS350, with and without `ip ssh password-auth`; ruff; node --check; `node tests/switch_face.cjs`; add, confirm key, poll and port dialog in Chrome against the simulated switch. Not run: PostgreSQL, image build, `tests/browser.cjs`.
- Watch — Not tried on a real CBS switch: check the prompts, a stack, a long LLDP table and a port change on a spare port. CBS250 and CBS350 report no traffic rates over SSH; SNMP does. Details in [cisco-business.md](docs/cisco-business.md).

## 2026-12-22 · Claude · Syslog and trap ports set in the console

- Branch `claude/syslog-firewall` · base `d72de53` · tip is the commit adding this entry.
- Feature — The syslog port can be chosen in Add firewall. It is saved for the site connector, which moves to it without a restart, and the firewall commands use it once the connector is ready.
- Feature — Syslog and traps and Sites › Connectors can change a connector's syslog and SNMP trap ports, and name the devices that still send to the old one.
- Feature — Switch setup, NTP and syslog, removal commands and the example configuration use the site connector's own ports.
- How — `receiver_ports.py` (states, checks, senders, host step), `site_config` sends `ports` only when set, `site_receiver.Intake` binds the new port before it closes the old one and keeps the old one on a conflict. Precedence: console, `CONNECTOR_INTAKE_PORTS`, registry, 514/162. `firewall.js logSetup` is shared by Firewall logs and Add device. Windows connector 0.9.1 adds one rule for UDP 5140, 5162, 5514, 10162 and 10514; the service's rights are unchanged.
- API and data — `GET /connectors/ports`, `POST /connectors/{id}/ports` (platform administrators, audited). Migration **090**: five nullable columns on `site_connectors`.
- Checks — Full suite on Windows, compared with a clean main: no failure that main does not have (test_deploy 14 and test_updater 8 need Linux tools; the others are Unix file modes and local tools). Browser check with a real receiver on loopback: pending, conflict, applied, read-only, desktop and mobile. Not run: PostgreSQL, a real MSI upgrade, Docker, ufw or firewalld host, a real FortiGate or switch.
- Watch — Update the server before the MSI: an old service's `CONNECTOR_INTAKE_PORTS` is carried over only when the connector already runs this version. OS10 and AOS-CX trap commands with another port are unconfirmed on real switches.

## 2026-12-22 · Claude · Connector syslog and trap ports can be changed

- Branch `claude/syslog-firewall` · base `d72de53` (rebased) · tip is the commit adding this entry.
- Feature — The site connector's syslog and SNMP trap ports can be changed when another program holds UDP 514 or 162. Windows setup names that program and offers a free port.
- Feature — Syslog and traps shows the port devices must send to and which program holds a taken port.
- Fix — A listener whose port was taken comes back by itself when the port is free. On Linux, a port that was busy during installation is no longer shown as listening, and the next run opens it.
- How — site_receiver.py: exclusive bind on Windows, retry every 60 s, `port_owner` (iphlpapi table and process list), status fields `ports` and `conflicts`. Windows ports are in the registry beside SyslogFrom (`site_firewall.ports`, MSI properties `STRATUM_SYSLOG_PORT` and `STRATUM_TRAP_PORT`). compose passes `CONNECTOR_PUBLISHED` and `CONNECTOR_BUSY`. Windows connector 0.9.0 (0.8.1 was never released).
- API and data — the connector's `intake` report has two new optional fields inside the stored JSON. Older connectors and hubs work unchanged. Migrations: none.
- Checks — test_syslog (with a real port conflict between two processes), test_site_firewall, test_site_install, test_connector_setup, test_connectors, test_connector_updates, test_release_notes, test_client_identity, test_firewall_logs, test_tunnel, test_e2e_setup, test_hub_traffic, test_app: 181 passed, 1 skipped on Windows. test_deploy on Windows: 39 passed, 3 skipped and the 14 failures known from `b1bb227`. Not run: a real install or upgrade of the MSI, a real FortiGate, real ufw, firewalld and Docker hosts, test_deploy on Linux.
- Watch — The hub replaces a connector's receiver code with its own version, so the server has to be updated too. Generated device configuration still names 514 and 162.

## 2026-12-22 · Claude · VMware ESXi hosts

- Branch `claude/esxi-hosts` · base `649938a` (main) · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — Infrastructure › VMware ESXi shows each host's virtual switches: port groups with their VLAN, the virtual machines on them, and the physical uplinks with link, speed and the switch port they connect to.
- Feature — See every virtual machine on each ESXi host, and the traffic going out of and into each of its network adapters, now and over 1 hour, 24 hours or 7 days.
- Feature — Add ESXi hosts with Add device › VMware host. A Read-only account on the host is enough. An uplink that loses its link opens an issue.
- Fix — Messages at the top of the Add device window are readable again. They were green text on the same green.
- How — `drivers.EsxiHost` reads the vSphere Web Services API (SOAP) with httpx and its own small XML reader, because the frozen Windows connector may lack `xml.etree`. Poll results cross the connector boundary as `remote_results.Esxi`. `virtual.py` stores and serves them; `virtual.js` is the page. Guide: docs/esxi.md.
- API and data — `GET /virtual`, `GET /virtual/traffic`. Tables `esxi_hosts` (encrypted latest report) and `esxi_traffic` (rates per poll, pruned with poll history). New device role `host`.
- Migrations — **089** (`esxi` platform row and both tables). Next free 090.
- Checks — Full suite on SQLite; `test_esxi.py` on PostgreSQL; ruff; `node --check`; `tests/switch_face.cjs`. The driver read `vcsim` (VMware's open-source simulator) over TLS with a pinned certificate, also with 130 machines. The page, one machine, the device panel, the network diagram and Add device were checked in Chrome on a local server with simulated hosts, wide and at 390 px. Not run: image build, `tests/browser.cjs`, the frozen Windows connector.
- Next — Poll a real ESXi host: traffic counters, CDP/LLDP hints and a distributed switch.
- Watch — Not run against a real ESXi host. `vcsim` has no real traffic counters. Distributed port group names come from VMware Tools, else show as a key. vCenter addresses are refused; add each host by itself.

## 2026-12-22 · Claude · Profile pictures

- Branch `claude/profile-picture` · base `41bad25` (main) · tip is the commit adding this entry. Merge to main approved by sam.
- Feature — Set your own profile picture: click your initials at the bottom of the sidebar, choose a picture, then drag and zoom to place it. It shows next to your name and on the Administrators page.
- How — `profile_pictures.py` (new module, in the Dockerfile) checks and stores a small square PNG or JPEG; app.js crops in the browser and keeps loaded pictures by revision, so refreshes do not fetch them again. The dialog is now called Your account and also opens from the avatar.
- API and data: `GET /account/picture?username=` (your own, or a person on your Administrators page; 404 otherwise), `POST /account/picture {image}` (base64), `POST /account/picture/remove`; `picture` (revision) in `/inventory`, `/account` and `/administrators`.
- Migrations: 088 `user_pictures`. Next free 089.
- Checks — Full suite on SQLite; test_profile_pictures also on PostgreSQL; ruff; node --check; browser run on a local server (upload, bad file, drag, zoom, keyboard, save, remove, another person's picture, 390 px). Not run: image build, `tests/browser.cjs`, a single sign-on account in the browser.
- Watch — Pictures from Microsoft 365 or Google are not imported.

## 2026-12-22 · Claude · Real provider logos on the Internet page

- Branch `claude/isp-logos` · base `2d9d1dd` · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — Network › Internet shows each internet provider's real logo next to its name.
- How — `provider_logo.py`: the worker takes the logo from the provider's PeeringDB record, else from its own website, and keeps it for 30 days in `threat_intel` as `isp:logo:<asn>`. It follows https to public addresses only, connects to the address it checked and refuses active SVG. No logo is bundled: open sets carry almost no providers and their Verizon mark is out of date.
- API and data — `GET /providers/<asn>/logo` (signed-in users, providers of their own sites only, sandboxed); `/internet` connections have `logo` and `logo_small`. `STRATUM_ISP_LOOKUP=0` turns logos off too.
- Migrations — none.
- Checks — Full suite on SQLite; `test_internet.py` and tenant isolation on PostgreSQL. Logos of Comcast, AT&T, Verizon, T-Mobile, Cox, Lumen and Optimum were fetched from their real websites and shown in Chrome, wide and at phone width.
- Watch — A provider whose website refuses the server keeps its first letters. Verizon offers only a 16-pixel icon, which is shown small.

## 2026-12-22 · Claude · Configure several ports at once

- Branch `claude/port-config-speed` · base `f07bea6` (main) · tip is the commit adding this entry.
- Feature — Network › Interfaces: tick several ports (shift-click selects the whole range, like `interface range`) and choose Configure selected to set the same description, on/off state, access or trunk type, VLANs, voice VLAN, PoE, edge port or BPDU guard on all of them at once. Only what you set changes; each port shows its own result.
- Fix — A poll that was already running when a port change finished no longer puts the old values back in the port list.
- How — Browser only (portconfig.js `pickBox`, `drawBar`, `openMany`, `manyForm`, `manyRun`; bar `#port-selection` in index.html). Each port goes through the existing read → plan → approve calls, one port at a time per switch and switches in parallel, so every port stays its own audited job with its own read-back and restore. Settings a port does not offer (`editable`) are left out for that port. One confirmation for all trunks and uplinks in the selection. Save to startup rides on the last port of each switch.
- API and data — no new endpoints. `port_config.settle` (called from `poll.record`) re-applies changes confirmed in the last `RECENT` (120 s) to a freshly stored poll result.
- Migrations: none.
- Checks — test_port_config.py 28 passed on SQLite; demo walk-through (the new steps in tests/browser.cjs, run on their own because the suite stops earlier on main); end-to-end on the real API with simulated NX-OS ports: three ports read and changed in about 4.5 s, a refused VLAN on one port left the other two applied. Not run on a real switch or a real connector site.
- Watch — A large selection is one read and one change per port, roughly 1.5 s each per switch; closing the dialog stops after the port in progress.

## 2026-12-22 · Claude · Port configuration no longer waits for a poll

- Branch `claude/port-config-speed` · base `f07bea6` (main) · tip is the commit adding this entry.
- Fix — Opening a port to configure it and applying a change take a second or two. They used to wait for the switch's next full poll to start and finish, which could take a minute or more on a large switch or a busy site.
- Fix — A port change shows in the port list as soon as the switch confirms it.
- API and data — Port jobs have their own fast path. Central: `poll.port_worker` (every 0.5 s) calls `port_config.take_local` → `drivers.port_run` → `port_config.finish_local`. Connector sites: a new job kind `port` in the hub exchange (`connector_hub.claim_port` / `accept_port`, `connector.perform`, `LIMITS["port"]`); the connector sends a `port` slot, so older connectors are never given one. The poll still carries a job that waited `port_config.FAST` (20 s), which covers older connectors. `port_config.finish` writes a confirmed change into `devices.latest` for that port and sets `due=0`. The dialog checks for the result every 0.5 s. `drivers.PORT_RETRY` first read-back after 0.5 s.
- Migrations: none.
- Checks — test_port_config.py 27 passed on SQLite; its server tests pass on PostgreSQL (pgserver). Full suite on SQLite with 4 workers before the last inventory change: 1,244 passed, 26 skipped. End-to-end against a simulated NX-OS switch: 0.9 s to open, 1.4 s to apply. Not timed on a real switch or a real connector site.
- Watch — Connector sites get the speed-up once the site connector has updated itself to this release. Port jobs can now run while a poll of the same switch is in progress.

## 2026-12-22 · Claude · Clients on the network diagram

- Branch `claude/diagram-clients` · base `e9371b5` (main) · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — The network diagram has a Clients switch: it shows who is connected to each switch and access point, on which port, with their download and upload, busiest first. Select a client for its details.
- Feature — Wireless clients on a Catalyst 9800 show how much traffic they use, in the diagram and in the client details.
- How — `topoClients` in `diagram.js` places the rows of `siteClients.snapshot()` (one row per MAC, most direct sighting). One row per switch port; a port with several clients shows the port total. Ports that carry a diagram link, including hand-corrected ones, are left out. The former Clients button is now Find client.
- API and data: `GET /wireless/clients` rows gain `rx_bps` (from the client) and `tx_bps` (to the client). `talkers.store` returns the rates it derives from the byte counters and `poll.record` keeps them in the encrypted AP report. `POST /diagrams` accepts `clients:<device>` positions. Migrations: none.
- Checks — full suite on SQLite, the changed areas on PostgreSQL, ruff, node --check. Browser: the demo on desktop and mobile, the new `tests/browser.cjs` steps on their own, and a local server fed through the real poll code (two switches, a phone with a PC, an AP, a 9800) as administrator and viewer. Not run: real devices, the whole of `tests/browser.cjs`.
- Next — Port rates for NX-OS, EOS, AOS-CX and the other switch platforms, and client rates for UniFi: today only IOS XE switches and the 9800 report them, elsewhere the rate is a dash.
- Watch — Wired clients still need an administrator account; viewers see wireless clients only.

## 2026-12-22 · Claude · One-line Linux connector install on a bare machine

- Branch `claude/one-line-linux-install` · base `fb918d0` · tip is the commit adding this entry. Merged to main at sam's request.
- Feature — One pasted command now does the whole site connector install on a new Ubuntu or Debian machine, even one without curl or sudo: it installs what is missing, downloads, pairs, starts the connector and says when it is connected. Find it under Sites › Connectors or Wizards › Connector setup, with the site's setup code filled in.
- Feature — When the server has both a public name and a LAN address, the Linux command can use either.
- Fix — The Linux installer waits for a new machine's background updates, adds Docker Compose when only Docker is there, and uses the distribution's Docker packages when Docker's site is unreachable.
- Fix — The Linux installer keeps its copy in `/opt/stratum-site/install.sh`, so rebuilding a site connector later works as documented.
- How — `site_install.linux_command` wraps everything in one `sh -c '…'`. `install-site.sh`: the Checking Docker step, `SELF` (the old `cp "$0"` ran after `cd` and silently failed for a relative name) and a wait for `connector.connected` in the container log.
- API and data: `install.apps[]` gains `linux` on direct hubs. Migrations: none.
- Checks — Real installs against a local hub: bare Ubuntu 24.04 as root, Ubuntu 22.04 as a sudo user while apt was locked, 24.04 with Docker's site blocked, a host with Docker but no Compose, a rebuild and a spent code. Docker's install script came from its GitHub repository. `test_site_install.py`, `test_deploy.py`, connector tests, both screens in Chromium. Not run: a real Debian or Raspberry Pi host, Cloudflare Tunnel mode.
- Watch — `claude/syslog-firewall` edits the port block, header and success text of `install-site.sh`; this leaves those lines alone.

## 2026-12-22 · Claude · Speed test on hosts with an incomplete root store

- Branch `claude/speed-test-trust` · base `62cfcdc` · tip is the commit adding this entry. Not pushed; waits for sam.
- Fix — The speed test no longer fails with a certificate error on Windows servers that lack a public root certificate. The connector brings the public roots itself.
- Fix — When a certificate is refused, the speed test page now names who issued it, so a firewall that inspects TLS can be told apart from a missing root certificate.
- How — `connector_link.web_context` adds certifi's roots (installed with httpx, in MSI 0.8.1 and the Docker image) to the system store; `wan_speed` and the tunnel's `public_context` use it. `CONNECTOR_PUBLIC_CA` alone still replaces both. New codes `untrusted` and `clock`; `speed_tests.error` holds `untrusted|Issuer`.
- API and data: tests gain `issuer`. Migrations: none.
- Checks — Reproduced with a trust store that lacks the root against speed.cloudflare.com: failed before, 783/240 Mbps after. Full suite on SQLite. Not run: the Windows host it was reported from.
- Watch — `connector_enroll` pairs with `public_context`, but the copy inside MSI 0.8.1 has the old one: a new install on such a host still needs ISRG Root X1 until the MSI is rebuilt.

## 2026-12-22 · Claude · Merge the afternoon's branches into main

- Branch `main` · base `bb2373c` · tip is the commit adding this entry. Approved by sam. One merge commit per release: `claude/site-map-clean` (two), `claude/site-internet-outages`, `claude/speed-test`, `claude/project-thread-5i7y5b` and `claude/project-thread-omtj9p`.
- How — Alert email had claimed migration 085 as well, so it is **087** here. `test_connectors.py::test_loopback` read the speed test report before the hub's reply could reach the connector and failed now and then; it waits for it now.
- API and data: none beyond the merged entries. Migrations: 085, 086 and 087, next free 088.
- Checks — see the push note in the thread: full suite on SQLite, the merged areas on PostgreSQL, and a PostgreSQL database from `bb2373c` upgraded with a saved mailbox. Not run: image build (no Docker daemon), `tests/browser.cjs`, a real site connector, real mailboxes.
- Next — Upgrade production, then register the Google and Microsoft sign-in apps once.
- Watch — A speed test fills the line, so the per-second pings show higher latency while one runs.

## 2026-12-22 · Claude · Alert email: one-click sign-in and SMTP

- Branch `claude/project-thread-omtj9p` · base `bb2373c` (main, 2026.12.22.14) · tip is the commit adding this entry. Local only, not pushed.
- Feature — Alerts › Email delivery: connect the sending mailbox with one click, Sign in with Google or Sign in with Microsoft. Stratum sends a first email to confirm it works.
- Feature — Add and remove alert recipients right on the card; the first mailbox you connect receives alerts until you add others.
- Feature — More ways to connect now includes an SMTP server with a user name and password, for the organization or a single site.
- How:
  - One Google and one Microsoft app per installation (`mail.apps`, saved encrypted in `automation_settings` as `mail_apps`, or `STRATUM_GOOGLE_CLIENT_ID/_SECRET`, `STRATUM_MICROSOFT_CLIENT_ID/_SECRET/_DIRECTORY`). Rows signed in this way keep `config.shared`; refreshes use the installation's app.
  - `POST /mail/signin` keeps the pending provider in the one-time flow, so the current mailbox keeps working until the sign-in finishes; the callback writes the row, seeds the organization's recipients and sends a confirmation through `deliver`.
  - SMTP: provider `smtp`, method `password`, ports 25, 465, 587, 2525, STARTTLS or TLS, readable errors.
  - Console: workflows.js mail cards (sign-in buttons, recipient chips, Sign-in apps panel for platform administrators, More ways to connect), workflows.css.
- API and data: `POST /mail/signin {site, provider}`, `GET`/`POST /mail/apps` (platform administrators). `/mail/sender` takes `host, port, security, username, password` for SMTP.
- Migrations — 087 (085 on the branch, renumbered in the merge): rebuilds `mail_settings` so `provider` may be `smtp`.
- Checks: pytest test_mail (9, also on PostgreSQL), test_alerts, test_automations, test_tenant_isolation, test_delegation, test_app; ruff; node --check; browser on a local server (cards, inline recipients, Sign-in apps panel, SMTP form). Not run against real Google or Microsoft.
- Next — Sam: register the Google and Microsoft sign-in apps once (Alerts › Email delivery › Sign-in apps), then Sign in with Google on the dev server.
- Watch — Two other threads branch off main and may claim 085 first; renumber at merge if so.

## 2026-12-22 · Claude · Remote console connects faster at connector sites

- Branch `claude/project-thread-5i7y5b` · base `bb2373c` (main) · tip is the commit adding this entry. Local only, not pushed.
- Fix — The remote console opens about a second sooner for switches at connector sites: the connector logs in to the switch while its connection back to Stratum is still being set up.
- How: `connector.console_session` starts `drivers.console_shell` in its own task (`hold`) before `outbound`; `relay` waits for whichever finishes last. A link the hub refuses closes the SSH session that was opening. Measured from the site PC: each fresh hub connection through Cloudflare is about 0.3 s per round trip (TLS, upgrade, channel, hello), and the lab switch's key exchange about 0.3 s, plus login.
- API and data: none. Migrations: none. Connectors pick it up with their next update.
- Checks: test_console_relay (new overlap test: two 0.8 s steps finish well under 1.4 s; a refused link closes the SSH attempt), test_console_setup, test_connectors passed; ruff. Not run: full suite, a live session through a real connector.
- Next — The rest of the wait is the connector's 1.5 s check-in before it sees the request (0.75 s on average) and the browser's ticket request. Both were left as they are.

## 2026-12-22 · Claude · Troubleshooting tab with an internet speed test

- Branch `claude/speed-test` · base `bb2373c` · tip is the commit adding this entry. Not pushed (sam asks for that).
- Feature — New Troubleshooting section with a speed test: measure a site's download, upload, latency and latency while busy from its site connector, with live progress and earlier results.
- How — `wan_speed.py` measures with standard library threads (new module in the connector release, `connector_runtime.EXTRA`); `speedtests.py` queues and stores; `troubleshooting.js` is the page. Sites without a connector are measured from the server and labelled so. See [troubleshooting.md](docs/troubleshooting.md).
- API and data: `GET` and `POST /speedtests`; `speed` key in the connector exchange, ignored by older connectors and hubs; `STRATUM_SPEEDTEST_URL`.
- Migrations: 086 `speed_tests`. 085 is claimed by the site ping, ISP and outages work.
- Checks — Full suite on SQLite 1,212 passed, 26 skipped; its server tests on PostgreSQL; browser run against a live hub, connector and a local server of known speed (180/22 Mbps read as 180/22.0); direct runs against speed.cloudflare.com, light and full. ruff clean for the changed files. Not run: image build, Windows, a real site connector.
- Next — Run it from sam's connector after the merge; the Windows MSI takes the module by signed update (launcher API 2).
- Watch — Cloudflare documents its speed test endpoints for token holders in a private beta. Calls without a token work today but carry no promise and are rate limited; the page explains a refusal and the server can be replaced.

## 2026-12-22 · Claude · Internet measured every second, provider and outages in the area

- Branch `claude/site-internet-outages` · base `bb2373c` · tip is the commit adding this entry. Local until sam pushes it.
- Feature — Network › Internet measures each site's connection with a ping every second: uptime, exact outages, latency, jitter, packet loss and call quality, from 15 minutes to 90 days back.
- Feature — Network › Internet names each line's internet provider with its network, address block, status page and your other sites on the same provider.
- Feature — Overview › Outages shows power, internet and severe weather trouble around each site's place on the map, and outages of your own sites nearby.
- How — `site_probe.py` runs in the site connector (or in the worker for sites without one), `wan_quality.py` stores ten-second blocks and five-minute sums, `isp.py` looks addresses up in a downloaded table, `outages.py` matches whole public feeds to counties on the server. No site name, position or address is sent out. See [internet.md](docs/internet.md).
- API and data — `GET /internet`, `POST /sites/{site}/internet`, `GET /outages`; the connector exchange has a `probe` message and the site configuration a `probe` key. `STRATUM_SITE_PINGS`, `STRATUM_ISP_LOOKUP` and `STRATUM_OUTAGE_FEEDS` set to 0 turn the parts off.
- Migrations — 085: `site_probes`, `site_pings`, `site_ping_history`, `site_outages`, `site_isp`.
- Checks — Full suite on SQLite 1,232 passed, 26 skipped; internet, outage, WAN, places, failover, offboarding and tenant isolation tests on PostgreSQL 98 passed, 4 skipped. Both pages opened in Chrome with simulated data, wide and at phone width, and in the demo. Not run: a real site, a Windows connector, the image build. The live ODIN, National Weather Service, IODA, IPtoASN and PeeringDB sources were read through this code on 2026-12-22.
- Next — Alerts for an outage or a poor connection; read a real site.
- Watch — ODIN's public data had not changed since 2026-12-08 when checked, so the Power section says it has no new data until ODIN publishes again. A site is measured once its connector has updated itself. IODA is copyright Georgia Tech and PeeringDB is for operational use only: check both terms before selling Stratum as a service.

## 2026-12-22 · Claude · Site map as a side panel

- Branch `claude/site-map-clean` · base `646e5d4` · tip is the commit adding this entry. Local only, not pushed.
- Feature — On Network-wide the site map is now a small panel on the left. The internet connection sits beside it and the device status below it.
- How — `#site-side` in index.html groups the map, internet connection, firewall traffic and charts; the grid areas in style.css follow what is shown (two or more links, one link, none, map folded or no sites). From 1000 px wide; narrower windows stack. In a narrow panel the state counts drop their words, which stay in the tooltip and for screen readers.
- API and data: none. Migrations: none.
- Checks — `test_app.py`, `test_places.py`, `test_wan.py`; Playwright on a seeded server at 1920, 1440, 1280, 1100, 900 and 390 px, sites with two, one and no links, map folded, card and placing, light theme, and the demo.

## 2026-12-22 · Claude · Cleaner site map

- Branch `claude/site-map-clean` · base `bb2373c` (main) · tip is the commit adding this entry. Local only, not pushed.
- Feature — The site map has a cleaner look: a quiet dotted map without frames, glowing dots for sites with offline ones pulsing, fewer place names, and simpler controls and site details.
- How — `sitemap.js` and the `.sm-*` styles only. The land is a dot pattern on a fixed grid, small lakes and town names appear when zoomed in, site names move left when the right side is taken, and sites without a position open from one line in the corner.
- API and data: none. Migrations: none.
- Checks — `test_app.py`, `test_places.py`, `test_wan.py`; Playwright on a seeded server: dark, light and midnight themes, phone width, card, cluster, placing a site, hide and show, and the demo.

## 2026-12-22 · Claude · Setup keeps an own Cloudflare Tunnel as it is

- Branch `main` · base `a386d56` · tip is the commit adding this entry.
- Fix — After an upgrade in a terminal, setup no longer starts the direct connector hub on TCP 443 when sites connect through your own Cloudflare Tunnel.
- How — `setup_cmd` checked only the `tunnel` profile; `has_tunnel` also reads `CONNECTOR_TUNNEL=1`, which `set-tunnel --own-cloudflared` writes.
- API and data: none. Migrations: none.
- Checks — `test_deploy.py` and `test_tunnel.py`. Not run: a real Docker host.
- Watch — An upgrade from before this commit still runs the old setup step at the end; `--yes` skips it.

## 2026-12-22 · Claude · Upgrade check recognizes Stratum's own ports 8000 and 8001

- Branch `main` · base `982142c` · tip is the commit adding this entry.
- Fix — `./stratumctl upgrade` and `doctor` no longer stop with "TCP 8000 is in use by another program" on a running installation where Docker lists ports 8000 and 8001 as one range.
- How — `own_port` in stratumctl reads ranges such as `8000-8001->8000-8001/tcp`; `check_port` and `set-hub` use it.
- API and data: none. Migrations: none.
- Checks — `test_deploy.py` with the range and a range that covers only one of the ports. Not run: a real Docker host.
- Watch — An installation before this commit needs `sudo ./stratumctl upgrade --skip-doctor` once, after its other checks pass.

## 2026-12-22 · Claude · Merge the day's branches into main

- Branch `main` · base `feccf9f` · tip is the commit adding this entry. Approved by sam. One merge commit per release: PR 37, `claude/switch-port-config`, `claude/network-diagram`, `claude/more-themes`, `claude/site-map`, `claude/dhcp-agent-installer`, `claude/syslog-firewall` and `claude/console-releases-2026-12-22`.
- How — `config_save.DEFAULT_ON` is `{"ports", "console"}`: both branches had introduced it with one name each. Release files were regenerated at every merge, so version numbers differ from the ones on the branches.
- API and data: none beyond the merged entries. Migrations: 081 to 084, next free 085.
- Checks — Full suite on SQLite 1,203 passed, 26 skipped; port configuration, diagram, WAN, places, console, connector, tenant isolation, offboarding and failover tests on PostgreSQL 168 passed, 4 skipped. A PostgreSQL database created by `feccf9f` upgraded to this code and every page of the console opened without a script error. node --check and `tests/switch_face.cjs` pass; ruff reports one finding, in test_mail.py. Not run: image build (no Docker daemon), mypy, `tests/browser.cjs`, a real Windows install, real devices.
- Next — Upgrade production with `./stratumctl upgrade`; install Windows connector 0.8.1 on one server first.
- Watch — `claude/project-thread-dcnioo` (scale-out cluster, cancelled) exists only on sam's PC and was left out.

## 2026-12-22 · Claude · Configure-mode console on by default

- Branch `claude/project-thread-1x687q` · base `bd7111d` · tip is the commit adding this entry. Not deployed (code now, GitHub later).
- Fix — The remote console opens in configure mode without changing any setting first. A platform administrator can still turn it off in Settings › Device writes.
- How: `config_save.DEFAULT_ON = {"console"}`; `enabled` and the Device writes page treat a missing `write_settings` row as on for it. An installation that saved it off keeps it off. The other device writes stay off by default.
- API and data: none. Migrations: none.
- Checks: test_console_setup (SQLite; configure tests on PostgreSQL), test_config_save, test_console_relay, test_reboots, test_software_updates, test_administration, test_firewall_vendors passed; ruff. Not run: full suite, browser.
- Watch — sam asked for this ("that just needs to be enabled by default"). An install where someone saved it off is not changed; turn it on once there.

## 2026-12-22 · Claude · Console says who can turn on configure mode

- Branch `claude/project-thread-1x687q` · base `feccf9f` · tip is the commit adding this entry. Not deployed (sam: code now, GitHub later).
- Fix — When configure mode is off, the device terminal now says what blocks you and how to fix it: signing in through an address set up for an organization, which carries no Global administrator rights, or an organization administrator account. Before, it showed only a general note.
- How: `gateway.configure_help(c, account, user)`; `GET /devices/{uid}/access` adds `configure_help` (None for Global administrators, who get the button); switch.js shows it.
- API and data: one new field in the access answer. Migrations: none.
- Checks: test_console_setup (SQLite; its configure tests on PostgreSQL), test_cloudflare_access, test_console_relay passed; ruff, node --check. Not run: full suite, browser.
- Watch — The dev server could not be reached from sam's PC (now on 10.42.10.0/24, no route to 10.10.10.254), so the live cause is unconfirmed. sam was asked whether app.stratumnetops.com is marked Internal management and whether Settings, Device writes shows for him. `security.py` has another thread's uncommitted edit; not part of this commit.

## 2026-12-22 · Claude · Connector installers allow syslog in the host firewall

- Branch `claude/syslog-firewall` · base `claude/dhcp-agent-installer` (`b1bb227`) · tip is the commit adding this entry. Local only, not pushed.
- Feature — The Linux site installer allows syslog (UDP 514) from the site's management networks when ufw or firewalld is active, and can take its own rules back.
- Fix — The Windows connector's firewall rules accept private networks and the site's own networks instead of any address. Saving the settings puts a missing rule back.
- How — `windows/site_firewall.py` holds the rule text for the MSI (netsh actions as before) and for `site_menu.apply`. Sources: MSI property `STRATUM_SYSLOG_FROM`, else the registry value kept from before (AppSearch), else `DEFAULT`. `site-firewall.sh` (new, in the site bundle) is run by install-site.sh; its rules are listed in `.firewall-rules`. Windows connector 0.8.1.
- API and data: none. Migrations: none.
- Checks — test_site_firewall (new: stub ufw and firewalld; the MSI opened by Windows Installer with the machine state ignored, never installed), test_site_install, test_connectors, test_syslog, test_connector_setup, test_client_identity, test_connector_updates, test_tunnel, test_e2e_setup, test_release_notes: 115 passed, 1 skipped on Windows. test_deploy and test_app on Windows: 54 passed, 14 failed; 13 fail the same on `b1bb227` and the other passes alone on both. Not run: test_deploy on Linux, a real install, upgrade or removal of the MSI (windows/verify_install.py on a hosted runner covers it), real ufw and firewalld hosts, the docker labs.
- Watch — MSIs since 0.4.0 already opened UDP 514 to any source, so a missing rule is probably not why sam's connector gets no syslog. Check Receivers first (docs/syslog.md#troubleshooting). The panel shows the container's listener even when the host port is unpublished.

## 2026-12-22 · Claude · DHCP/DNS agent: its own installer and a three-step setup

- Branch `claude/dhcp-agent-installer` · base `claude/project-thread-1x687q` · tip is the commit adding this entry (then the Windows 0.8.0 build adds both MSIs). Sam did not find the agent setup and asked for a simpler workflow.
- Feature — A separate Stratum DHCP/DNS Agent installer (Stratum-DHCP-DNS-Agent-x64.msi) next to the Site Connector one. It opens straight on the agent setup and opens no ports on the server.
- Feature — Sites has a DHCP/DNS agents button on each site's row, in Site settings and in the site's Connectors. Add agent copies the setup code and offers the installer download in one step.
- Feature — On a Windows DHCP or DNS server, or when an agent setup code is on the clipboard, setup opens on the agent with the code filled in.
- How — windows/installer.py `Product` builds both MSIs from one payload (same UpgradeCode, own ProductCode and name, `--agent` launch argument, no FwAdd rows for the agent; the STRATUM_OLD upgrade row is now max-inclusive so either installer replaces the other of the same release). windows/build.py writes both. site_service.main takes `--agent` (kept through elevation). site_setup: `server_roles` (DHCPServer/DNS service keys), `agent_code` (only a valid `stratum-dhcp:` code from the clipboard), `opens_as_agent`; the agent page has "This is a site connector". api: `WINDOWS_AGENT` download and `agent` checksum in `/connectors/downloads`. clientdetail.js `manage(site)`: Add agent form first, copy on add and on New setup code, steps with the download; removed an input pattern that Chrome rejects under the v flag.
- API and data — `GET /connectors/downloads` adds `agent`; `GET /connectors/download/Stratum-DHCP-DNS-Agent-x64.msi`. No migration.
- Checks — test_site_install (new `test_setup_opens_on_the_agent_role`), test_app, test_client_identity, test_connector_updates, test_deploy; dialog checked in headless Chrome (demo with a stubbed API). test_connectors::test_connector_downloads needs the 0.8.0 MSIs built on Windows. Not run: the MSIs on Windows.
- Watch — The browser clipboard copy needs HTTPS (or localhost); otherwise the code is shown to copy by hand.

## 2026-12-22 · Claude · Site map and internet connection on Network-wide

- Branch `claude/site-map` · base `feccf9f` (main) · tip is the commit adding this entry. Local only, not pushed.
- Feature — Network-wide has a site map: every site as a pin with its health, circles for sites close together, and the site's devices and internet address when you click it. The map is built in, so site locations never leave your server.
- Feature — Creating a site asks for its address, or its latitude and longitude, and puts it on the map. Existing sites use the location they already have, and administrators can move any pin.
- Feature — Network-wide shows each site's internet connection from its firewall: the WAN address, primary and backup links, availability, drops, latency, jitter and packet loss over 24 hours, 7 days or 30 days.
- API and data: `GET /places`, `POST /sites/{site}/position`, `GET /wan?site=&hours=`; inventory sites carry `position`; `POST /sites` accepts `latitude` and `longitude`. Connector results may carry `wan`. New `places.py`, `wan.py`, `sitemap.js`, `wan.js`, `map_data.py` with its generated `map_data.js` and `places.tsv.gz`. Meraki polls add `uplinksLossAndLatency` (optional). See [docs/site-map.md](docs/site-map.md).
- Migrations: **083** `sites.latitude/longitude`, **084** `wan_links` and `wan_history` (10-minute buckets, 30 days). 081 is `claude/switch-port-config`, 082 is held for the network diagram.
- Behavior: a site with every device stale or failing now reads Offline instead of Needs attention, also on the organization overview.
- Checks: full suite on SQLite 1,160 passed, 22 skipped; `test_wan`, `test_places`, `test_offboard`, `test_app`, `test_connectors`, `test_database_failover`, `test_meraki` and `test_tenant_isolation` also on PostgreSQL 16; Playwright on a seeded server and in the demo (dark, light, phone width). `tests/browser.cjs` stops at line 245 on `main` and here alike (4 enroll profiles instead of 3), so its later steps were not reached. No image build: no Docker daemon in this environment.
- Next — read a real FortiGate with an SD-WAN performance SLA or link monitor, a real MX, and an ASA or PAN-OS; raise an issue when a WAN link is down or unstable.
- Watch — The FortiGate link monitor and SLA columns come from FORTINET-FORTIGATE-MIB and were only tested with simulated answers. A hub on this version accepts connectors on the earlier one; WAN data starts once the connector has updated.

## 2026-12-22 · Claude · Six more console themes

- Branch `claude/more-themes` · base `feccf9f` (main) · tip is the commit adding this entry. Local only, not pushed.
- Feature — Six new color themes: Evergreen, Slate, Espresso, High contrast, Lavender and Blush. The Appearance menu now lists dark themes first, then light.
- API and data: none (`appearance.css`, `appearance.js`). `stratum.theme` keeps its existing values. Migrations: none.
- Checks — Text, status and button colors in the six new themes measure at least 4.5:1 on every surface (High contrast at least 7:1). `test_app.py`, `test_release_notes.py` and `tests/switch_face.cjs` pass. The browser suite's theme loop, now covering all 13 themes, passes at 1376 and 390 px when run on its own. Skipped: full pytest, PostgreSQL, image smoke. `tests/browser.cjs` as a whole fails earlier on unchanged main: `#enroll-profiles button` count is 4, expected 3, and the organization picker count is 6, expected 3 (seen on this branch, not rechecked on main).
- Next — A new dark theme also goes in the two `.object-icon` selectors in `appearance.css`; a new light theme goes in the shared light `:is()` list.
- Watch — `releases.js`, `CHANGELOG.md` and this log will conflict with the other local branches (`claude/switch-port-config`, `claude/site-map`, network diagram). Regenerate the release files when merging.

## 2026-12-22 · Claude · Network diagram with live traffic and corrections

- Branch `claude/network-diagram` · base `2aeaac9` (`claude/switch-port-config`) · tip is the commit adding this entry. Local only, not pushed.
- Feature — The network diagram has a cleaner layout and shows traffic moving along each link, in both directions, with the rate from the last poll.
- Feature — Administrators can correct the network diagram: move devices, reconnect, add or hide links and set ports. The result is saved for everyone at the site.
- Feature — Select a link in the diagram to see its ports, speed and use, and who reported it. Check lists links that the neighbor reports do not fully confirm.
- Fix — A cable reported differently by its two ends is drawn once in the network diagram.
- API and data — New `diagrams.py`: `GET /diagrams?site=`, `POST /diagrams` `{site, revision, layout: {nodes, added, hidden}}` (administrators; 409 on a stale revision; devices no longer at the site are dropped; audited). Topology code moved from `operations.js` to the new `diagram.js` (`topoCables` matches both ends, `siteLinks` applies the saved corrections, `topoAuto` lays out, `topoTraffic` animates).
- Migrations — 082 `site_diagrams`.
- Checks — Full suite on SQLite (Python 3.12, 4 workers): 1,154 passed, 22 skipped. `test_diagrams.py` on SQLite and PostgreSQL: 4 passed each. ruff on the changed Python and node --check pass. Browser: the new diagram steps of `tests/browser.cjs` run on their own, and signed in against a local server with made-up devices (move, save, conflict between two administrators, reload, viewer cannot edit). 69 devices and 135 links draw in about 60 ms. Not run: mypy, the image smoke test, the whole of `tests/browser.cjs` (already fails on main, see below), real switches.
- Next — Compare the diagram with a real site's cabling and LLDP reports.
- Watch — Rates are as fresh as the poll interval (120 s by default). Corrections change only the drawing: discovery, Wired clients and Trace MAC still use the reports.

## 2026-12-22 · Claude · One-screen port configuration

- Branch `claude/switch-port-config` · base `feccf9f` (main) · tip is the commit adding this entry. Local only, not pushed.
- Feature — Configuring a port is one screen: change the settings, see what will change, press Apply. The result shows in place.
- API and data: none (the server still plans, checks the digest and reads back; `portconfig.js` asks for the plan and approves it in one click, or after "Apply anyway" when the plan needs confirmation). Migrations: none.
- Checks — node --check; the demo walk-through, the new `tests/browser.cjs` port steps run on their own, and the end-to-end run against a simulated NX-OS switch (apply, trunk warning, refused change restored, device page button, settings off and on) pass. No Python changed since the full suite passed at the previous commit.
- Watch — The separate review step, the equivalent-commands list and the tick box are gone from the dialog at the owner's request; the plan's `lines` are still returned by the API. Save to startup is ticked by default when that write is on.

## 2026-12-22 · Claude · Configure switch ports from the console

- Branch `claude/switch-port-config` · base `feccf9f` (main) · tip is the commit adding this entry. Local only, not pushed: sam sends it to GitHub later. A patch and a bundle are in the project files folder `switch-port-config/`.
- Feature — Configure a switch port from its panel or from Network › Interfaces: access or trunk, access, native, allowed and voice VLANs, description, shut down, edge port, BPDU guard, speed, duplex, PoE and storm control. Cisco IOS, IOS XE and NX-OS, Arista EOS and HPE Aruba CX.
- Feature — Every port change is read from the switch first, shown for review with the equivalent commands, read back afterwards and undone if the switch did not take it. Risky changes to trunks and uplinks ask for confirmation.
- Feature — Port changes are on by default. A platform administrator can turn them off in Settings › Device writes.
- Fix — The sign-in page and the site diagram no longer say "Monitoring only".
- API and data — New `port_config.py`: `GET /devices/{id}/port-config?port=`, `POST …/port-config/read`, `POST …/port-config` (plan without `approve`, queue with the plan digest; `confirm` for risky changes; `save` when Save to startup is on). Jobs ride on the poll like config_save: `poll.claim` and `connector_hub.claim_poll` add `port` to the job (lease extended to 150 s), the poller runs `drivers.port_run` before `observe` and returns `_port` = `{code, config, saved?}`; `port_config.record` validates it strictly (connector replies are untrusted). Device code is the "Switch port settings" section of `drivers.py` (connectors ship it): `port_job`, `port_lines`, `port_parse`, `port_from_xe`/`port_to_xe`, `PORT_FEATURES`, `PORT_CODES`. `platforms.PORT_CONFIG` capability; `platforms.js` regenerated. `write_settings` name `ports`, on when no row exists (`config_save.DEFAULT_ON`). Console: `portconfig.js` (`portConfig.open(d, port)`), `#port-config` dialog, demo support `window.previewPortConfig`.
- Migrations — 081 `port_jobs`.
- Checks — `test_port_config.py` 25 passed (simulated NX-API, eAPI, RESTCONF, AOS-CX REST and an IOS shell: read, apply, read-back, restore, refused, lost contact, connector path, roles, plan digest). Full suite on SQLite with 4 workers: 1,146 passed, 22 skipped; the four that did not pass in that run (the capability matrix in docs/drivers.md, since regenerated, and three tests that need the logging plugin the run had turned off) pass when re-run. PostgreSQL (pgserver, Python 3.12): the server tests of test_port_config.py and test_config_save.py, 22 passed, which applies 081. Ruff clean on the changed files; mypy shows nothing new. Browser: an end-to-end run against a simulated NX-OS switch behind the real API and poller (apply, confirmation on a trunk, a refused change restored, the device page button, the settings switch off and on) and the demo on desktop and mobile; those two scripts are not in the repository. Nothing was tested on a real switch.
- Next — Lab validation on one switch of each platform before production (docs/port-config.md "Limits"). Then: Junos and AOS-S, VLAN creation, port-channel membership, bulk edit of several ports.
- Watch — AGENTS.md rule changed: port changes are the one device write that is on by default (owner's request, 2026-12-22). The Interfaces list **Configure** button now opens the port dialog on the five platforms; the older plan editor (`configureSwitch`) is reached from the dialog's "Routed port, SVI and more" link and the device page's Configure button. `tests/browser.cjs` already fails on main at line 245 (4 enrollment profiles, 3 expected) and at the `#console-key` check; the new port steps in it were run separately.

## 2026-12-22 · Claude · Requests no longer wait for a proxy name that does not resolve

- Branch `claude/slow-requests-proxy-lookup` · base `feccf9f` (main) · tip is the commit adding this entry.
- Fix — With cloudflared on another machine and `STRATUM_TRUSTED_PROXIES` left at its default, every request could wait seconds for a DNS lookup and pages took 20 seconds or more to load. The lookup now happens at startup and then in the background.
- How — `security.py` had two functions named `_addresses`; the later one (for `internal_target`) replaced the cached one, so `trusted()` ran `getaddrinfo` on the event loop for every request. The cached one is now `_proxy_addresses`, refreshed in a thread while the last answer stays in use. `api.lifespan` does the first lookup.
- API and data: none. Migrations: none.
- Checks: new test in test_hardening; full SQLite suite 1,125 passed, 22 skipped, 1 failed (`test_software_updates.py::test_schedule_checks`, which also fails on `feccf9f`). With a simulated 4 s lookup failure a request took 8 s before and 0.01 s after. ruff check reports one finding, also on `feccf9f`. Not run: PostgreSQL suite, real Docker install.
- Watch — Installs with their own cloudflared should still set `STRATUM_TRUSTED_PROXIES` to its address, or visitors share the proxy's address in sign-in limits and logs.

## 2026-12-21 · Claude · Install guides for the public repository

- Branch `claude/project-thread-1x687q` · base `efdf021` (main) · tip is the commit adding this entry.
- Fix (docs) — The one-line installs clone `main` from the public repository and ask for no GitHub token. Upgrades follow `main`.
- API and data: none. Migrations: none. Checks: release_notes.py --check; no `codex/one-command` or token prompt left in README.md and docs/install.md.
- Watch — Servers installed from `codex/one-command` still follow it. Move them with `git checkout -B main` in the install folder, and set `STRATUM_UPDATE_BRANCH=main` if `.env` has it. The dev server needs this.

## 2026-12-21 · Claude · Example address in the Cloudflare Access guide

- Branch `claude/project-thread-1x687q` · base `a0ee736` · tip is the commit adding this entry.
- Fix (docs) — The Cloudflare Access bootstrap example used a real person's address. It now uses `jdoe@example.com`, before the repository is published.
- API and data: none. Migrations: none. Checks: release_notes.py --check.
- Watch — The earlier address is still in this branch's history.

## 2026-12-20 · Claude · Tunnel rotation test waits for the site's confirmation

- Branch `claude/project-thread-1x687q` · base `bfb6e54` · tip is the commit adding this entry. Local only, not pushed.
- Fix (tests) — `test_connector_rotates_through_tunnel` checked the site's confirmation the moment the hub listed it, and failed once under load. It now waits. No product change.
- API and data: none. Migrations: none.
- Checks: full suite at `bfb6e54` on Windows 1,058 passed (this test plus the known Windows-only failures in test_updater, test_console_grants and test_connector_rotation); test_deploy on Ubuntu 54 passed.
- Next — sam: finish the dev server install, then the two Cloudflare hostnames.

## 2026-12-21 · Claude · Installer asks where the data lives

- Branch `claude/project-thread-1x687q` · base `50c90eb` · tip is the commit adding this entry. Local only, not pushed.
- Feature — The first install asks where to keep the data: on this server (Enter), or on an external PostgreSQL server. For an external one it asks for the connection, tests it before Stratum starts and creates the tables. If the test fails you can test again, correct it, or keep the data on this server for now.
- Feature — Moving to an external PostgreSQL server later no longer stops Stratum from the command line: `./stratumctl move-database` asks the same questions and runs the same live move as Settings › Database.
- Fix — Moving from one external database to another could leave out the history collected during the copy, and used the old server as the fallback. The history is now sent and the onboard copy stays the fallback.
- Fix — Testing a database with another CA certificate no longer replaces the certificate the current database uses.
- How:
  - `database_prompt.sh` (sourced by install.sh and stratumctl): questions, password percent-encoded in shell, URL only in the environment. install.sh `--local-db`; install.ps1 asks the same (no CA file question).
  - `dbfailover.py` CLI `ca|check|move`: `check` tests DATABASE_URL before the first start (accepts a Stratum database whose device secrets this key opens), `move` queues the worker's `prepare()` and follows it. A missing database is created when the user may. `prepare()` sends late history from the source; `db.Router` keeps the onboard fallback when DATABASE_URL is itself remote. A server without a standby is a note, not a failure.
  - `migrate_database.py` (offline copy) is no longer called by stratumctl.
- API and data: none. Migrations: none.
- Checks:
  - test_database_failover with `STRATUM_DB_LAB=1` on real PostgreSQL 16: 12 passed, including a second move between external databases under load and the install check.
  - test_deploy: new installer tests (local on Enter, external with a CA file, retry, fall back to local, move-database) pass, as do the other installer tests. 12 failures on this Windows checkout, all also failing on `50c90eb` (file modes, git or docker missing from the test PATH).
  - ruff, node --check, `sh -n`; install.ps1 parsed and its question function run. Not run: a real Docker install on Linux or Windows, browser check of Settings › Database.
- Next — Run a fresh install on a spare Linux host with an external PostgreSQL server.
- Watch — After a move from the console or stratumctl, `.env` still names the onboard database and `doctor` reports that one; the external connection is in the state volume.

## 2026-12-20 · Claude · Dashboard and site connectors on separate ports

- Branch `claude/project-thread-1x687q` · base `32082a3` · tip is the commit adding this entry. Local only, not pushed.
- Feature — The dashboard and site connectors have their own ports, 8000 and 8001, so two Cloudflare hostnames can point at one server. Port 8001 answers only site connectors.
- Feature — `./stratumctl set-tunnel APP --connector HOST` (and `--connector-host` in the installer) gives remote sites their own hostname. Sites still connect over https on 443, and sites paired under the earlier hostname keep working.
- How:
  - `serve.py` runs `api:app` once on two sockets behind `PortGuard`, which decides by the local port. One process, so the terminal and connector sessions stay together. The API image starts it instead of the uvicorn command.
  - `CONNECTOR_DEDICATED=1` also takes `/stratum/connector/` and `/stratum/site/` off port 8000, except for hostnames in `CONNECTOR_ALIASES`. The default 0 changes nothing for existing installs.
  - Compose publishes `STRATUM_CONNECTOR_PORT` (8001) on `STRATUM_LISTEN`; the health check covers both ports; `doctor` checks 8001.
- Fix (tests) — The AI review tests replaced `threading.Thread` for the server's own pool too and failed at random.
- API and data: none. Migrations: none.
- Checks: test_ports (new: both ports on a real server with https in front, a site pairs and connects on the connector port, setup codes carry https and no port, set-tunnel). test_deploy on Ubuntu (Python 3.14, stubbed docker) 50 passed. Not run: a real Docker build, a live Cloudflare tunnel.
- Next — sam: create `connect.stratumnetops.com` in Cloudflare (it has no DNS record yet) with service `http://SERVER:8001`, then run `set-tunnel app.stratumnetops.com --connector connect.stratumnetops.com --own-cloudflared`.
- Watch — That command sets `STRATUM_PUBLIC_URL` to the dashboard hostname. `ha.py`, the Helm chart and `k8s.yaml` still use one port.

## 2026-12-20 · Claude · Terminal opens at every address of the server

- Branch `claude/project-thread-5i7y5b` · base `ae39fa3` · tip is the commit adding this entry. Local only, not pushed.
- Fix — The device terminal opens at any HTTPS address Stratum is served from. With a second hostname it stopped at "Connection unavailable" while the rest of the console worked.
- How: `gateway.trusted_origin` accepted only `STRATUM_PUBLIC_URL`; it now uses `security.allowed_origin` like other requests (public address or the request's own host), HTTPS only. An explicit `STRATUM_CONSOLE_ORIGIN` is still the only origin accepted.
- API and data: none. Migrations: none.
- Checks: dev server handshakes before the fix: `stratum.montg.pro` 101, `app.stratumnetops.com` 403. Console setup and relay tests on SQLite and PostgreSQL, hardening and Cloudflare Access tests passed. test_console_grants: 2 failures on Windows only (`os.chown`). Not run: full suite, a signed-in terminal on the dev server.
- Next — Merge into `claude/project-thread-1x687q`, deploy, and open the terminal at both hostnames.

## 2026-12-20 · Claude · Roll back the scale-out cluster

- Branch `claude/project-thread-1x687q` · base `2d8c136` · tip is the commit adding this entry. Local only, not pushed.
- Reverts `5d9eedc` and `2d8c136` completely, at sam's request: the target is one Stratum app, one PostgreSQL database and two Cloudflare connectors. External PostgreSQL (`7bc9e76`) and alert email (`aaed7f9`) are unchanged.
- Fix — The high availability cluster from release 2026.12.20.17 is removed: the join codes, the installer choice, the separate connector port and the cluster upgrade turns are gone. Stratum runs as one app on one database again.
- The separate connector port (8001) went too: only `cluster_node.py` ran that listener. Both Cloudflare hostnames use the app on 8000, as in [docs/cloudflare-tunnel.md](docs/cloudflare-tunnel.md).
- API and data: `POST /system/cluster/code` and `/system/cluster/remove`, and events 1906–1911, are gone.
- Migrations — 079 removed. It never reached a server.
- Checks: every other file is identical to `7bc9e76`; app, database failover, HA, console relay, events, registry, tenant isolation and alert tests 77 passed on SQLite; app, database failover and registry 26 passed on PostgreSQL. Not run: the full suite, browser, Docker.
- Watch — The older two-host presets (`ha.py`, `compose.ha.yaml`) predate this work and stay. The cluster code remains on local branch `claude/project-thread-dcnioo`.

## 2026-12-20 · Claude · External PostgreSQL behind a FortiGate virtual server, with an onboard fallback

- Branch `claude/project-thread-1x687q` · base `aaed7f9` · tip is the commit adding this entry. Local only, not pushed.
- Feature — All data on an external PostgreSQL (Patroni cluster behind a FortiGate virtual server whose health check asks Patroni's `/primary`). Stratum connects with TLS, keepalives and `target_session_attrs=read-write`, drops broken connections after a failover and answers 503 with Retry-After for the few seconds it takes.
- Feature — Settings › Database: status (serving node, replication, failovers, onboard copy age), Connect the external database with Test, and Prepare and switch: schema by migrations, live copy, a few seconds' pause to copy the last changes and verify row counts, switch. Every cluster node follows within seconds.
- Feature — Onboard fallback: settings mirrored to `state/fallback.db` every 5 minutes; after 45 s without the database Stratum runs on it (monitoring on, changes paused, banner), and after 30 s of recovery switches back and replays the outage history exactly once.
- Feature — `install-database.sh` on the Patroni leader: role and database (SCRAM, pg_monitor), TLS, sync replication, pg_hba and `/primary` checks, prints the pg_hba lines, FortiGate ldb-monitor and VIP commands and the settings for Stratum.
- How:
  - `db.py`: `Router` is `db.engine` (primary from `state/database.json` or DATABASE_URL; fallback when `state/database-mode.json` says so), `tcp_args`, `failover_error`/`watch_failover`, HA fence only on primary engines, `init(target)`.
  - `dbfailover.py`: worker loop (probe, fallback/restore, mirror, queued move job), `send_history` with `fallback_replays` markers, `inspect_target`, console API. `poll.py` runs it and pauses during staging; `api.py` pause middleware and 503 handlers.
  - `updater.database_in_use`: backups and restores follow the chosen external database; the updater service gets STRATUM_KEY.
  - Console: settings.js Database tab, app.js banner from `/inventory` `database_mode`, style.css.
- API and data: `GET /settings/database`, `POST /settings/database/test`, `/connect`, `/mirror` (platform administrators). `/inventory` adds `database_mode`. Events 2000–2010 (`database.*`).
- Migrations — 078: `installation` (identity, so one installation never takes over another's database), `fallback_replays`.
- Checks:
  - pytest test_database_failover (6 unit tests; with `STRATUM_DB_LAB=1`, three lab tests on real PostgreSQL 16: leader killed mid-run with a streaming replica promoted behind a simulated first-alive VIP, writes back 1.2 s after the VIP moved; both nodes down then back, outage history replayed once; move of a populated onboard install to an empty server under load; install-database.sh against a real server with Stratum's full schema built as the new role).
  - test_app, test_log_destinations, test_cluster, test_updater, test_deploy: same failures as the unchanged base on this Windows checkout (36, bash and Docker tests), none new.
  - ruff, ruff format, node --check. Not run: a real Patroni cluster and FortiGate, browser check of the Database tab.
- Next — Sam: run install-database.sh on the Patroni leader, add the FortiGate commands it prints, then Settings › Database › Test and Prepare and switch on the dev server. In a cluster set `STRATUM_FALLBACK=on` on exactly one node.
- Watch — HA thread owns install.sh, stratumctl, docs/ha.md; this commit adds only a pointer paragraph to docs/install.md. `stratumctl move-database` still sets DATABASE_URL directly; both paths work with the fallback.

## 2026-12-20 · Claude · Alert email over Google Workspace and Microsoft 365

- Branch `claude/project-thread-1x687q` · base `8ff242d` · tip is the commit adding this entry. Local only, not pushed.
- Feature — Alerts › Email delivery: each organization sends alert and automation email from its own Google Workspace, Gmail or Microsoft 365 mailbox, signed in with OAuth. Stratum keeps no mailbox password.
- Feature — Four ways to connect: a Google service account with domain-wide delegation, a Microsoft 365 app registration with Mail.Send (Stratum creates the certificate to upload), or signing in to the mailbox with Google or Microsoft.
- Feature — Organization administrators choose the organization mailbox and alert recipients; a site can use its own mailbox, its own recipients or both. Send test shows the provider's reason when something is wrong.
- How:
  - `mail.py`: tokens (RFC 7523 JWT for the Google service account, client credentials with `sso.client_assertion` or a secret for Microsoft, refresh tokens with PKCE sign-in), Gmail `users.messages.send` and Graph `sendMail`, readable errors (AADSTS codes, Graph and Gmail codes). Secrets sealed with `db.vault()`; refresh tokens rotate; `keep_alive` refreshes signed-in mailboxes daily from the alerts worker.
  - `alerts.dispatch` email: mailbox first, `STRATUM_ALERT_ROUTES` SMTP as fallback; failures log the readable reason. `automations.deliver` email: mailbox of the run's site or the organization, platform SMTP as fallback.
  - Site rename moves a site's mailbox row (tenancy._write_site); `/sites/remove` deletes it.
  - Console: workflows.js Alerts page (mail cards and setup panel), workflows.css; automations.js hints. Dockerfile copies mail.py.
- API and data: `GET /mail`, `POST /mail/sender`, `/mail/recipients`, `/mail/test`, `/mail/connect`, `GET /mail/oauth/callback` (no session; bound to a one-time hashed state).
- Migrations — 080: `mail_settings` (tenant, site; `''` is the organization), `mail_oauth_flows`.
- Checks:
  - pytest test_mail (new, 7, also on PostgreSQL), test_alerts, test_automations, test_tenant_isolation, test_delegation, test_app, test_organizations, test_administration on SQLite.
  - ruff, node --check. Browser on a local server: cards, Microsoft app setup with certificate, Google sign-in for a site, the sign-in address.
  - Not run: real Google or Microsoft tenants, test_deploy.
- Next — Sam: register an app in Entra (or a Workspace service account), set the organization mailbox on the dev server and press Send test. See docs/email-alerts.md.
- Watch — Other threads (external database, HA cluster) have uncommitted work in this checkout; this commit holds only this feature's hunks of api.py, Dockerfile, docs/README.md and tenancy.py.

## 2026-12-20 · Claude · UPS power monitoring

- Branch `claude/project-thread-1x687q` · base `a0d791b` · tip is the commit adding this entry. Local only, not pushed.
- Feature — Infrastructure › UPS power: a new sidebar section that shows every UPS at the site with whether it runs on mains, battery or bypass, its charge, runtime left, load, input and output power, battery temperature, last self-test and alarms.
- Feature — Add device › UPS for APC, Eaton, CyberPower, Vertiv, Tripp Lite and any network card that speaks the standard UPS-MIB, read over SNMP. Stratum only reads; it never switches a UPS or its outlets.
- Feature — Monitoring raises UPS on battery, UPS battery problem, UPS not protecting its load and UPS load high, and automations can now start when a UPS runs on battery or reports a battery problem.
- How:
  - `drivers.SnmpUps` (subclass of SnmpFirewall for the SNMP session): UPS-MIB RFC 1628 first, APC PowerNet-MIB for APC cards or as fallback. OIDs checked against RFC 1628 and PowerNet-MIB 4.0.9. Never names upsControl.
  - Platform `ups`, role `ups` (`platforms.is_ups`). Result key `ups` (`remote_results.Ups`) kept in `devices.latest`; no new table.
  - `issues.ups()` from `issues.observe`; `STRATUM_UPS_LOAD` (default 90).
  - Triggers `env.ups_battery` (now available) and new `env.ups_fault` read those issues.
  - Console: `ups.js` (page and device panel), Infrastructure group in index.html, enroll.js UPS kind and makers, firewall_vendors.js monograms, issues.js filter, visuals.js `power` art. Dockerfile and .dockerignore list ups.js.
- API and data: `GET /ups.js`. No new routes; the page uses the device list.
- Migrations — 077: `INSERT INTO device_platforms VALUES ('ups')`.
- Checks:
  - pytest on SQLite: test_ups (new, 6), test_app, test_issues, test_automations, test_registry, test_platforms, test_firewall_vendors, test_snmp_query, test_snmp_switch, test_threat_intel, test_config_save, test_tenant_isolation, test_remote_guard, test_wired.
  - ruff check and format; node --check.
  - Browser on a local server with seeded UPS samples: the page, filters, device panel and Add device › UPS.
  - PostgreSQL: test_ups and test_registry.
  - Skipped: test_deploy, tests/browser.cjs.
- Next — Poll a real UPS card on the dev server (an APC NMC and one RFC 1628 card) and compare with its web page.
- Watch:
  - Site connectors need a release with `SnmpUps`; older ones report a poll error for a UPS until they update.
  - The client nicknames thread works in the same checkout (api.py, style.css overlap); this commit holds only the UPS hunks.

## 2026-12-20 · Claude · Client nicknames

- Branch `claude/project-thread-1x687q` · base `2eede49` · tip is the commit adding this entry. Local only.
- Feature — Network › Clients: site administrators can give a client a nickname from its details panel, like a UniFi client alias. The list shows the nickname above the name the network reports, sorts by it and finds it in the search.
- How:
  - Kept per site and MAC in `client_aliases`, so it survives IP and host name changes and covers DHCP-only clients.
  - `client_identity.set_nickname` (site administrators, `_scope`, site must exist; empty name clears), audited with the nickname and a shortened MAC.
  - `siteclients.js` pairs nicknames to rows by site and MAC (last three bytes for viewers); `clientdetail.js` has the Nickname section.
- API and data:
  - `POST /clients/nickname {site, mac, name}` (≤64 characters).
  - `GET /clients/identities` adds `aliases` (viewers get shortened MACs); `POST /clients/detail` adds `nickname`.
- Migrations — 076: `client_aliases` (tenant, site, mac, name, updated, actor).
- Checks:
  - pytest test_client_identity (new test_client_nicknames), test_app, test_tenant_isolation on SQLite; test_client_nicknames on PostgreSQL.
  - ruff, node --check.
  - In the browser on a local server: set, rename and clear a nickname, list display and search.
- Watch — Committed alongside uncommitted UPS work in the same checkout: only this feature's hunks of api.py and style.css were staged.

## 2026-12-20 · Claude · Merge: Automations phase 1

- Branch `claude/project-thread-1x687q` · merge of `7b1acb7` (claude/project-thread-kxf5it, based on `462cec1`) onto `30f7448`. Migration 074.
- Feature — Operations › Automations: workflows that run on their own when a device goes offline or comes back, reboots, runs hot on CPU or memory, raises a hardware alarm, changes configuration or fails a backup, an interface goes down, flaps, is err-disabled or runs above a utilization threshold, a BGP or OSPF neighbour drops, a site connector goes offline or a whole site is down, or on a daily, weekly, monthly, one-time or cron schedule in each site's time zone.
- Feature — A guided builder (WHEN, IF, THEN, OTHERWISE, FINALLY, ON RECOVERY) with a plain-English summary before anything is enabled. New automations start disabled; Simulate runs one against current data and sends nothing.
- Feature — Actions in this phase only read, report and notify: Microsoft Teams, email and signed webhooks; incidents that open and resolve themselves; poll now, connector, site, upstream, interface, trend and event checks; configuration backups and their verification; a health report. Device changes are not available to automations yet.
- Feature — Five templates: device offline investigation, site outage correlation (one incident instead of one per device), high bandwidth utilization, nightly configuration backups and a daily network health report.
- Feature — Execution history with a step-by-step timeline, retry of failed steps and cancel; scheduled automations also appear on Scheduled tasks. Organization stop and a platform emergency stop.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest test_automations, test_app, test_administration, test_reboots; node --check; ruff.

## 2026-12-20 · Claude · Multi-tenant administration, phase 9: tests, docs and report

- Branch `claude/cloudflare-access-sso` · base `98297a0` · tip is the commit adding this entry. Local only.
- Docs: docs/multi-tenant.md has the design, permission matrix and isolation table. docs/cloudflare-access.md has the Cloudflare and Entra steps, the CLI bootstrap, recovery and security notes. Sam has the final report as a Claude Doc.
- Full suite on Windows with SQLite: 989 passed, 17 skipped, 5 failed, 8 errors. None come from this work:
  - Windows only: os.chown, fcntl and file modes in test_updater, test_console_grants and test_connector_rotation.
  - Already in the code: test_log_destinations::test_event_ids has no ID range for the `console.*` events.
- Not run here: test_deploy (only its image module check ran), helm lint, and tests/browser.cjs. Run them on Linux before a production upgrade.
- Known gaps against the spec:
  - Onboarding has no logo upload, no suggested hostname, and its sites step takes names only.
  - The connector step only shows instructions.
  - Opening an organization is not blocked until its address is operational.
  - The Add administrator wizard has no Select all or site-tag step.
- State: access mode off everywhere. Cloudflare unchanged. Nothing pushed.
- Next — Sam: create the internal Access application, link the admin account, restrict port 8000, then try mode `access`. Enforcing is Sam's decision.

## 2026-12-20 · Claude · Multi-tenant administration, phase 8: connector and data isolation review

- Branch `claude/cloudflare-access-sso` · base `65a9a7a` · tip is the commit adding this entry. Local; merged into `claude/project-thread-1x687q` for the dev server.
- Fix — API tokens of a suspended or archived organization no longer read anything until it is reactivated.
- Fix — Connection checks started from a customer's own sign-in address stay inside that customer's organization, and disabled accounts can no longer run them or pending guarded changes.
- How:
  - `read_api.authenticate` joins organizations and requires status `active`.
  - `connection_checks.check_scope` reads `access_app`, applies `cf_access.restriction` and requires `disabled IS NULL`.
  - `guard_worker` requires `disabled IS NULL` for the plan's actor.
- Review: the isolation table in docs/multi-tenant.md covers every entry point, with the residual risks: the published port 8000 and the `/stratum/` bypass.
- Checks:
  - pytest on SQLite: test_read_api, test_cloudflare_access, test_changeguard, test_connection, test_connectors, test_remote_guard.
  - The same new tests on PostgreSQL.
  - ruff.
- Next — Phase 9: full test run, docs and the final report.

## 2026-12-20 · Claude · Multi-tenant administration, phase 7: new customer onboarding wizard with drafts

- Branch `claude/cloudflare-access-sso` · base `4dc2fc6` · tip is the commit adding this entry. Local; merged into `claude/project-thread-1x687q` for the dev server.
- Feature — Add organization now opens a six-step New customer wizard (organization, sign-in address, first administrator, sites, connector, review) that saves a draft after every step.
- Feature — Unfinished customers are listed under Onboarding drafts on the Organizations page, where any Global administrator can continue or discard them; a draft stays closed to its own people until it is opened.
- Feature — The sign-in step shows the Entra and Cloudflare values to set by hand and never asks for Cloudflare credentials; the AUD tag can be added later.
- How:
  - New `onboarding.py` and `onboarding.js`.
  - The organization exists from step 1 with status `draft`, and table `onboarding` keeps the step and the entered values.
  - Each step reuses `tenancy.save_organization`, `cf_access.save_app`, `administrators.create` and `tenancy.save_site`, so the same checks and audit apply.
  - Finish sets the organization active. Discard removes its Access records and deletes the organization, after the name is typed to confirm.
  - The organization overview adds `lifecycle`, shown as a Draft, Suspended or Archived tag.
- API and data:
  - `GET /onboarding` lists drafts.
  - `POST /onboarding` starts a draft (Organization fields).
  - `GET /onboarding/{id}`.
  - `POST /onboarding/{id}/step {step 1–5, data, skip}`.
  - `POST /onboarding/{id}/finish`.
  - `POST /onboarding/{id}/discard {confirm}`.
  - All are Global administrator only.
- Migrations — 073: `onboarding` (tenant, step, data, created, updated, actor).
- Checks:
  - pytest: test_onboarding (new, 2), test_app, test_administration and test_tenant_isolation on SQLite; test_onboarding on PostgreSQL.
  - ruff.
  - In the browser on a local server, the full wizard: draft, address, administrator, sites, connector skipped, review, and the drafts list.
- Next — Phase 8: connector and data isolation review.
- Watch:
  - The release-notes generator reads only the first line of each `- Feature —` bullet. Phases 5 and 6 used nested lists, so releases 2026.12.20.8 and earlier lost their sub-points. Keep Feature lines on one line.
  - Accounts created in a discarded draft remain, without access.

## 2026-12-20 · Claude · Multi-tenant administration, phase 6: switcher favorites and recents

- Branch `claude/cloudflare-access-sso` · base `462cec1` · same commit as phase 5. Local; merged into `claude/project-thread-1x687q` for the dev server.
- Feature — The organization and site switcher stays in place under the STRATUM logo. Each organization and site now has a star:
  - Starred organizations and sites are listed under Favorites at the top.
  - The last five you chose appear under Recent.
  - The rest follow under All organizations or All sites.
  - Searching matches the display name too and lists everything that fits.
- How — `scopePicker` in app.js keeps favorites and recents per browser in localStorage: `stratum.scope.favorite.org`, `stratum.scope.recent.org`, and `stratum.scope.favorite.site.<org>`. Each result is a row holding the choose button and a star button. Arrow keys move between the choose buttons.
- API and data — none. Migrations — none.
- Checks:
  - In the browser on a local server: starring moves Contoso under Favorites, and choosing an organization lists it under Recent.
  - `node --check`.
  - The Playwright browser suite (`tests/browser.cjs`) was not run: Playwright is not installed on this machine.
- Next — Phase 7: the new organization onboarding wizard with saved drafts.

## 2026-12-20 · Claude · Multi-tenant administration, phase 5: Administrators page and Add administrator wizard

- Branch `claude/cloudflare-access-sso` · base `462cec1` · tip is the commit adding this entry (one commit with phase 6). Local; merged into `claude/project-thread-1x687q` for the dev server.
- Feature — The Administrators table shows each person's name, email, how they sign in, which Cloudflare Access address they use (bound, invited or waiting for approval), and when they last signed in.
- Feature — Details opens a side panel with every action on one person:
  - change access and assign sites;
  - copy their permissions to another account;
  - edit name and email;
  - invite to a sign-in address;
  - sign out everywhere;
  - disable or enable the account, and make or remove Global administrator (Global administrators only);
  - remove access.
- Feature — Add administrator is a five-step wizard: person, role (Global administrator, organization administrator, organization read-only, site access), sites, sign-in and review.
  - A new account invited through Cloudflare Access gets no Stratum password.
  - New password accounts are offered only while Cloudflare Access sign-in is off.
- How — New `administrators.py` (directory with sign-in facts, `create`, `copy`, `profile`, `addresses`) and `administrators.js` (table columns, side panel, wizard).
  - `tenancy.assign(..., new_account=)` creates a password-less account (`sso.UNUSABLE_DIGEST`, `sso_provider='cloudflare-access'`) in the same transaction as the access grant and the invitation.
- API and data:
  - `GET /administrators[?everyone=true]`; `everyone` is Global only and lists all accounts with their organizations.
  - `POST /administrators` {username, display_name, email, access, sites, tags, global_admin, sign_in: access|password|existing, app, password}.
  - `GET /administrators/addresses`.
  - `POST /administrators/copy` {source, target}.
  - `POST /administrators/profile` {username, display_name, email}.
- Migrations — none.
- Checks:
  - pytest test_administration (8, including the new directory and wizard test), test_app, test_tenant_isolation, test_cloudflare_access, test_sso and test_hardening on SQLite; test_administration on PostgreSQL.
  - ruff.
  - In the browser on a local server: the table, the side panel, all five wizard steps and Settings › Authentication › Cloudflare Access.
- Next — Phase 6 (same commit).
- Watch:
  - An organization administrator edits the profile only of people whose access is entirely inside their organization.
  - The email is a contact detail and never links a sign-in.

## 2026-12-20 · Claude · Automations, phase 1: event and scheduled workflows

- Branch `claude/project-thread-kxf5it` · base `462cec1` (claude/project-thread-1x687q) · tip is the commit adding this entry. Local, not pushed, not deployed.
- Feature — Operations › Automations: workflows that run on their own when a device goes offline or comes back, reboots, runs hot on CPU or memory, raises a hardware alarm, changes configuration or fails a backup, an interface goes down, flaps, is err-disabled or runs above a utilization threshold, a BGP or OSPF neighbour drops, a site connector goes offline or a whole site is down, or on a daily, weekly, monthly, one-time or cron schedule in each site's time zone.
- Feature — A guided builder (WHEN, IF, THEN, OTHERWISE, FINALLY, ON RECOVERY) with a plain-English summary before anything is enabled. New automations start disabled; Simulate runs one against current data and sends nothing.
- Feature — Actions in this phase only read, report and notify: Microsoft Teams, email and signed webhooks; incidents that open and resolve themselves; poll now, connector, site, upstream, interface, trend and event checks; configuration backups and their verification; a health report. Device changes are not available to automations yet.
- Feature — Five templates: device offline investigation, site outage correlation (one incident instead of one per device), high bandwidth utilization, nightly configuration backups and a daily network health report.
- Feature — Execution history with a step-by-step timeline, retry of failed steps and cancel; scheduled automations also appear on Scheduled tasks. Organization stop and a platform emergency stop.
- How — `automation_catalog.py` (triggers, conditions, actions, templates, summaries), `automations.py` (validation, versions, detection from issues/latest/backups/connectors, scheduling with DST handling, durable lease-based run queue with step checkpoints and retries, idempotent outbox, API functions), `automations.worker()` in `poll.main()`, `automations.js`/`automations.css`, `schedules.js` adds automation slots. Runs act as the automation's owner, rebuilt from the users table before every step (no stored session or JWT); a revoked owner blocks the run and suspends the automation. Destination URLs, recipients, signing secrets and the SMTP password are vault-encrypted and never returned. Events 1510–1513 `alert.automation.*`.
- API and data — `GET /automations/catalog`, `/automations/overview`, `/automations[?archived=true]`, `POST /automations`, `POST /automations/summary`, `POST /automations/templates`, `GET|POST /automations/{id}`, `POST /automations/{id}/status|duplicate|run|simulate`, `GET /automations/runs`, `GET /automations/runs/{id}`, `POST /automations/runs/{id}/cancel|retry`, `GET /automations/scheduled`, `GET|POST /automations/destinations`, `POST /automations/destinations/{id}/remove|test`, `GET /automations/deliveries`, `GET /automations/settings`, `POST /automations/settings/organization|platform`. All scoped to the caller's organization and sites.
- Migrations — 074: `automations`, `automation_versions`, `automation_state`, `automation_runs`, `automation_steps`, `automation_destinations`, `automation_outbox`, `automation_incidents`, `automation_locks`, `automation_settings`. 075 claimed and unused.
- Checks — test_automations (24) on SQLite and PostgreSQL; test_tenant_isolation, test_administration, test_cloudflare_access, test_app; ruff; node --check automations.js, schedules.js, app.js; full suite on Windows shows no new failures (test_deploy, test_updater, test_connectors, test_events and test_log_destinations::test_event_ids fail the same on the base). Page checked in a local browser against a local server: template → builder → save and enable → simulate → run timeline, destinations, scheduled jobs and Scheduled tasks.
- Next — Phase 2: approvals, change windows and write actions through ChangeGuard with pre/post checks and rollback. Try Teams and email against real endpoints on the dev server.
- Watch — The worker runs inside the poller. Detection reads `issues`; new issue kinds need a trigger mapping in `automations.subjects()`. See [docs/automations.md](docs/automations.md).

## 2026-12-20 · Claude · Build fix: access_setup.js in the build context

- Branch `claude/project-thread-1x687q` · base `f15ac46`. Local and on the dev server only.
- Fix — The server image builds again: the new sign-in setup script was missing from the files the build is allowed to copy, so the upgrade to this version stopped and rolled back by itself.
- How — `.dockerignore` gains `!access_setup.js`. `test_app.py::test_dockerfile_copies_only_files_the_build_context_keeps` checks every file named in a `COPY` line of both Dockerfiles against the `.dockerignore` whitelist, so the next new root file fails a test instead of a deploy.
- Checks — the new test fails without the line and passes with it; pytest test_app; ruff.

## 2026-12-20 · Claude · Multi-tenant administration, phase 4: sign-in through Cloudflare Access per hostname

- Branch `claude/cloudflare-access-sso` · base `7d58676` (`claude/project-thread-1x687q`, merged in) · tip is the commit adding this entry. Local; merged into `claude/project-thread-1x687q` for the dev server.
- Feature — Settings › Authentication › Cloudflare Access: one record per public hostname. There is an internal management address for Global administrators and one address per customer organization, each with its own Access application (AUD), Microsoft 365 tenant ID, status and test result. People are bound per address by invite, then a verified sign-in, then approval. Email never links an account.
- Feature — Sign-in has three modes: Off (default, unchanged), Access addresses (no second Stratum sign-in, and no password form on those addresses) and Enforced (every address needs Access). Enforced requires an operational internal address, a bound Global administrator, a session through it and typing ENFORCE. It is not switched on anywhere.
- Feature — The sign-in page signs people in automatically on an Access address, and explains when they are waiting for approval, unbound or refused. Signing out also ends the Cloudflare Access session.
- How — New `cf_access.py`:
  - PyJWT RS256 with exact issuer and AUD; exp, nbf and iat with 30 s leeway; `type=app`; service tokens refused; Entra `tenantid` and `objectidentifier` read from the `custom` claim.
  - Certs cache with refetch on an unknown key ID (at most once a minute) and stale keys kept up to 24 h.
  - Fixed refusal reasons, with the audit rate-limited.
- How — The `protect` middleware verifies the token against the Host's record and sets `request.state.access`.
  - `who()` drops a session whose address or identity does not match.
  - A session through a customer address gets `app_tenant`. `tenancy.context` then opens only that organization and never platform rights; `gateway.authorize` does the same for consoles.
  - The console WebSocket checks Access itself.
  - `/login` and `/auth/sso/*` refuse on Access addresses and when enforced.
  - Exempt: `/health`, `/stratum/`, and `/api/v1` with a bearer token.
- API and data:
  - `GET /auth/providers` adds `access` {mode, password, state, email, hostname, logout}.
  - `POST /auth/access/session`.
  - `GET /settings/authentication/access`, which org admins see filtered to their own address.
  - `POST /settings/authentication/access/apps`, `…/apps/{id}/status|delete|test`, `…/invite`, `…/approve`, `…/unlink`, `…/mode`.
  - `/logout` returns `{access_logout}` for Access sessions.
  - Events 1211 `auth.access.failed` and 1212 `auth.access.denied`.
  - Server console: `python db.py --access-status | --access-mode off|access | --access-internal | --access-invite | --access-approve | --access-unlink | --disable-account | --enable-account`.
- Migrations — 072: `access_apps`, `access_links` (per application; unique per account and per Entra object), `access_invites`, and `sessions.access_ref` and `access_app`.
- Checks:
  - pytest test_cloudflare_access (new, 25: forged, expired, wrong AUD or issuer, rotation, service token, cross-address, same email in two tenants, Global administrator through a customer address, disabled, suspended, enforced lockout guard, console recovery, org admin limits, no tokens in audit).
  - test_tenant_isolation, test_hardening, test_sso, test_administration, test_app, test_events.
  - test_deploy image module check (PYTHONUTF8=1). The installer tests fail on Windows here as before.
  - PostgreSQL for test_cloudflare_access and test_administration.
  - ruff; `node --check`.
- Next — Phase 5: the Administrators page and Add administrator wizard, with binding to an address as a step.
- Watch:
  - Docs are in `docs/cloudflare-access.md`, covering Cloudflare and Entra steps, recovery and security notes.
  - The dev server publishes the API on 0.0.0.0:8000. Before Enforced, restrict it to cloudflared.
  - Live Cloudflare changes and Enforced wait for Sam.
  - New dependency: `PyJWT==2.15.1`.

## 2026-12-20 · Claude · Merge: Scheduled tasks can plan restarts and updates

- Branch `claude/project-thread-1x687q` · merge of `8a65d1f` (claude/scheduled-tasks-page) onto `11d9b46`.
- Feature — Scheduled tasks has a Schedule a task button. Choose Restart or Software update, search and pick the device (it says which devices already have a task, are offline, restart only by hand or cannot be restarted), then set the time in the same dialog a device page opens. Choose another device goes back to the list.
- Feature — Upcoming tasks show how long until they run and can be cancelled from the list. The page refreshes by itself (every 5 seconds while a task runs, otherwise every minute) and right after the dialog closes. Deleting a software image now asks first.
- Fix — An upcoming restart or update no longer drops off Scheduled tasks once 50 newer tasks exist at the site.
- Fix — Choosing a time that daylight saving skips or repeats no longer fails on a Windows-hosted server (`%-d` date format).
- How — Plain merge; `CHANGELOG.md` and `releases.js` regenerated by the commit hook. No migration.
- Checks — pytest test_reboots, test_app, test_administration; node --check schedules.js and app.js.

## 2026-12-20 · Claude · Multi-tenant administration, phases 2 and 3: role hierarchy and account safety

- Branch `claude/cloudflare-access-sso` · base `4b05e34` · tip is the commit adding this entry. Local; merged into `claude/project-thread-1x687q` for the dev server.
- Feature — Global administrators can grant or remove Global administrator for another account, disable or re-enable an account (its sessions end at once) and sign an account out everywhere. Nobody changes their own Global role or disables themselves, and the last active Global administrator stays.
- Feature — Organizations can be suspended, archived and reactivated by Global administrators after typing the name. Suspended and archived organizations close to their own people at the next request; monitoring keeps running.
- Feature — Organizations keep a display name, customer identifier (unique), time zone and primary contact.
- Fix — Single sign-on no longer overwrites access an administrator assigned by hand: organizations with a direct grant and a directly granted Global administrator are kept at every sign-in, and such an account still signs in when no group maps.
- How — `tenancy.context` adds `level` (global, organization, organization-read, site, read, monitor), hides non-active organizations from members and archived ones from the switcher. New `tenancy.set_status`, `set_global`, `set_disabled`, `end_sessions`, `active_globals`, `access_snapshot`, `denied` (event `auth.permission.denied`, id 1210, also from `require_admin` and refused organizations). `tenancy.log(..., detail=)` stores before/after JSON; `assign` and `revoke` record it. `sso.provision`/`_clear` touch only `memberships.source='sso'` rows and respect `users.admin_source='direct'`. `who()` and `/login` refuse `users.disabled`; `start_session` stamps `users.last_login`. `db.py NAME admin` sets `admin_source='direct'` and re-enables the account.
- API and data — `POST /organizations/status {id,status,confirm}`, `POST /administrators/global {username,enabled}`, `POST /administrators/disable {username,disabled}`, `POST /administrators/sessions/end {username}`. `POST /organizations` and `/organizations/current` accept `display_name`, `customer_id`, `timezone`, `contact`. `/inventory` user gains `level`.
- Migrations — 071: users `disabled`, `email`, `display_name`, `last_login`, `admin_source`; memberships `source` (existing SSO accounts marked `sso`); organizations `status`, `display_name`, `customer_id` (unique), `timezone`, `contact`, `logo`, `created`; audit `detail`; index `memberships_tenant`.
- Checks — pytest test_administration (new, 7), test_tenant_isolation, test_hardening, test_sso, test_app, test_events on SQLite; test_administration and test_tenant_isolation on PostgreSQL (13 passed); ruff.
- Next — Phase 4: per-hostname Cloudflare Access applications (migration 072). The console UI for these endpoints comes with the Administrators page (phase 5).
- Watch — Role helpers for other work: `user["level"]`, `tenancy.require_admin(user, organization=True|platform=True)`, `tenancy.denied(user, what)`, `tenancy.active_globals(c)`. `organizations` now has more columns: always insert with named columns.

## 2026-12-20 · Claude · Multi-tenant administration, phase 1: review

- Branch `claude/cloudflare-access-sso` · base `ccb7e6a` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. Local only.
- How — Sam's multi-tenant administration spec (December 20) replaces the first Cloudflare Access spec: Access handles all interactive sign-in, no hybrid mode and no public password, one Access application per hostname and organization. New `docs/multi-tenant.md`: role model, permission matrix, ten gaps and the Access design (per-application identity links, Global administrator only through the internal application).
- API and data — none.
- Migrations — 071 (organization and account fields) and 072 (Access applications and links) are claimed for the next phases; 073 reserved.
- Checks — pytest test_tenant_isolation, test_hardening, test_sso (29 passed) as the baseline.
- Next — Phases 2 and 3: account status and last Global administrator protection, organization status, Global administrator assignment in the console.
- Watch — The dev server runs at stratum.montg.pro; the stratumnetops.com hostnames in the spec are configuration only. Enforcement and live Cloudflare changes wait for Sam.

## 2026-12-20 · Claude · Scheduled tasks: schedule from the page

- Branch `claude/scheduled-tasks-page` · base `ccb7e6a` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. Committed locally, not pushed.
- Feature — Scheduled tasks has a Schedule a task button. Choose Restart or Software update, search and pick the device (it says which devices already have a task, are offline, restart only by hand or cannot be restarted), then set the time in the same dialog a device page opens. Choose another device goes back to the list.
- Feature — Upcoming tasks show how long until they run and can be cancelled from the list. The page refreshes by itself (every 5 seconds while a task runs, otherwise every minute) and right after the dialog closes. Deleting a software image now asks first.
- Fix — An upcoming restart or update no longer drops off Scheduled tasks once 50 newer tasks exist at the site.
- Fix — Choosing a time that daylight saving skips or repeats no longer fails on a Windows-hosted server (`%-d` date format).
- How — schedules.js: picker mode inside `#task-dialog` (`pick`, `pickerList`, `pickHint`), page split into `#tasks-upcoming`, `#tasks-finished`, `#software-library` containers so a refresh never clears a chosen upload file; `rowsOf()` merges the task sources, so another source (automations) adds one mapper there. New `upload` icon in app.js; style.css `.task-pick*`, `.tasks-head`, compact empty states.
- API and data — new `GET /tasks/devices?site=` (any signed-in user, scoped): `{restarts_on, updates_on, zones:{site:tz}, devices:[{id,name,site,platform,model,release,online,restart:"api"|"manual"|"unifi"|null,software,restart_open,update_open}]}`. `GET /restarts` and `GET /software/jobs` list open tasks first, then the 50 newest.
- Migrations — none.
- Checks — pytest test_reboots (+1) and test_software_updates on SQLite and PostgreSQL; ruff; node --check; Playwright click-through against a local server (picker, back, cancel from the list, no page errors). Full suite and tests/browser.cjs not run.
- Watch — the page still shows the 40 newest finished tasks only; a device's dialog has its own history.

## 2026-12-20 · Claude · Merge: Organizations and Sites menu items removed

- Branch `claude/project-thread-1x687q` · patch of `5e571dd` (site switcher thread, on top of `54fd744`) applied to the dev-server line.
- Fix — The Organizations and Sites items are gone from the sidebar. Both pages open from the switcher at the top: choose the organization or site name, then the directory link.
- How — Applied with a three-way merge; `tests/browser.cjs` keeps this line's security-menu assertions and uses the patch's `openDirectory` helper.
- Checks — pytest test_app; in the offline demo: no Organizations or Sites buttons in the sidebar, both directory pages open from the switcher, no page errors. The browser suite was not run.

## 2026-12-19 · Claude · Merge: site switcher at the top of the sidebar, server security review fixes

- Branch `claude/project-thread-1x687q` · merge of `54fd744` (claude/site-switcher-top-bar) and the patch of `929cd61` (server security review, migration 070) into the dev-server line.
- Fix — Console access set up on a switch's page now expires after 7, 30 or 90 days. When it runs out, an administrator renews it on the device page; existing console access runs out 30 days after it was set up.
- Fix — Every Stratum container keeps its logs to 50 MB, and the polling worker and connector hub report unhealthy when they stop.
- Feature — Health tells platform administrators when the in-app updater is running with control of Docker, when the trusted proxy setting matches nothing, and when security events stay only on the server. Settings › Updates offers the operator upgrade first.
- Feature — `./stratumctl set-listen ADDRESS` publishes the console on one private address of the server, for a tunnel or proxy on another machine, and `./stratumctl doctor` warns about broad listeners, the updater, proxy trust, off-server logs, stale or untested backups and a pending restart.
- Feature — The organization and site switcher sits at the top of the sidebar again, under the Stratum logo, as in Meraki. It is an accent card with ORGANIZATION and SITE labels so the current scope stands out. The desktop header now holds only the menu button, search and the page tools.
- How — The switcher is a plain merge. The review fixes were applied as a patch with a three-way merge; `test_console_setup.py` keeps both sides' tests. Console resume, take-over and the one-click configure mode from this line are unchanged; saved console access now also has an end date.
- Migrations — 070 comes with the patch.
- Checks — pytest test_console_setup, test_console_relay, test_hardening, test_network, test_app; ruff; node --check.
- Watch — Saved console access now ends after 30 days (90 at most) and an organization administrator renews it with one click in the terminal. That is one more click than Sam asked for; it is his call whether to lengthen it.

## 2026-12-19 · Claude · Fixes from the December 19 server security review

- Branch `claude/project-thread-1x687q` · base `fef1c67` · tip is the commit adding this entry. Sam shared an external review of the dev server (findings 02 to 08; the SSH password rotation, 01, is out of scope: dev box). Committed locally, not pushed.
- Fix — Console access set up on a switch's page now expires after 7, 30 or 90 days. When it runs out, an administrator renews it on the device page; existing console access runs out 30 days after it was set up.
- Fix — Every Stratum container keeps its logs to 50 MB, and the polling worker and connector hub report unhealthy when they stop.
- Feature — Health tells platform administrators when the in-app updater is running with control of Docker, when the trusted proxy setting matches nothing, and when security events stay only on the server. Settings › Updates offers the operator upgrade first.
- Feature — `./stratumctl set-listen ADDRESS` publishes the console on one private address of the server, for a tunnel or proxy on another machine, and `./stratumctl doctor` warns about broad listeners, the updater, proxy trust, off-server logs, stale or untested backups and a pending restart.
- How — `gateway.stored_grant` returns nothing past `console_access.expires`; `GRANT_DAYS`/`MAX_GRANT_DAYS`. `ConsoleSetup.days`, `POST /devices/{uid}/console-setup/renew` (org admin, refused while Device writes block the access, audited), `/devices/{uid}/access` adds `expires`, `expired`, `max_days`. `/console-setup/auto` never renews an expired row. `GET /system/posture` (platform admin, fixed text) from `security.unresolved_proxies`, `updates.read_status`, `log_destinations.public`. compose `x-logging` anchor, worker pulse health check (poll.heartbeat now always runs), hub TCP check like the fleet preset. switch.js renew form and Available for; operations.js server findings; settings.js operator card.
- API and data — new `GET /system/posture`, `POST /devices/{uid}/console-setup/renew`; `console-setup` takes `days` (1–90) and returns `expires`.
- Migrations — 070: `console_access.expires`, existing rows `stamp + 30 days`.
- Checks — see the commit's thread report: test_console_setup (+3), test_hardening (+1), full suite on SQLite; `docker compose config` with every profile and the lab overlay; `sh -n` and a sandbox `doctor` run. Not run: PostgreSQL, a browser click-through, Docker health checks on a live host.
- Next — Sam's decisions: a short-lived operator-started updater (no standing Docker socket), backup encryption with a separate key and off-server copies, off-host log destination, separate connector hostname and Cloudflare Access/Entra for people. Ops on the dev box: `set-listen` to the LAN address plus the DOCKER-USER rule in docs/security.md, `STRATUM_TRUSTED_PROXIES` set to the tunnel host, pending reboot.
- Watch — 069 is on `claude/firewall-vendors-asa-pan-wg` and this branch; this entry claims 070. Renewing console access ends an open session (the grant hash changes).

## 2026-12-19 · Claude · Windows connector 0.7.0: DHCP/DNS agent role

- Branch `claude/project-thread-1x687q` · base `333288f` · tip is the commit adding this entry. Local and on the dev server only.
- Feature — The Windows app can now be a DHCP/DNS agent: on a Windows DHCP or DNS server choose Set up the DHCP/DNS agent instead, paste the setup code from Stratum, and it reports leases and names through the site connector (Windows connector 0.7.0).
- Feature — Sites › Connectors has an Add DHCP/DNS agent button, and the agent's setup code comes with a download link for the installer.
- Fix — The Windows connector opens TCP 6516 in Windows Firewall so DHCP/DNS agents can reach it.
- How — `windows/site_service.py`: `AGENT` marker (`Site\dhcp-agent.json`), `save_agent`, `set_account` (LocalSystem for the agent, LocalService for the connector), `agent_work` (Runtime.choose/activate, `dhcp_role.Collector` + `run_once`, signed updates through `Runtime.stage`, status tokens). `site_menu.apply_agent`, `site_setup.pair_agent`/`agent_problem` and the agent pages. `site_status.STATES` gains `agent`, `agent-starting`, `agent-waiting`, `agent-unpaired`. `installer.py`: VERSION 0.7.0, firewall rule `Agents` TCP 6516, custom action `AgentAccount` (5862). `app.js manageConnectors` wires `#add-dhcp-agent` to `clientDetail.manage()`.
- API and data — none. `api.WINDOWS_CONNECTOR_VERSION` 0.7.0.
- Migrations — none.
- Checks — pytest test_site_install (agent pairing: wrong code, success, the agent's own sentence, nothing else shown), test_connectors (download version and hash), test_client_identity; ruff. With the MSI build environment on Windows 11: `agent_work` against a real `dhcp_role.Listener` over TLS on loopback (unpaired, then paired and reporting, secret stored with DPAPI, clean stop).
- Watch — Not run on a Windows DHCP or DNS server: the cmdlets under LocalSystem, the account switch and an agent self-update need the pilot. The agent's update check asks its connector every two minutes and re-downloads only a release it has not declined.
- Next — Pilot on Sam's DHCP/DNS server.

## 2026-12-19 · Claude · Merge: eight more firewall vendors, CVE full-release matching

- Branch `claude/project-thread-1x687q` · merge of `0dbd33a` and `fef1c67` (cloud threads) into the dev-server line.
- Fix — Catalyst switches and 9800 controllers report their full running release (17.9.4a, 26.2.1) instead of the train from the configuration, so their CVEs are checked.
- Fix — Cisco's public security advisories download again; the Cisco site refused Stratum's requests.
- Feature — The CVEs page checks SonicWall, Sophos, Check Point, Juniper SRX, pfSense, OPNsense and MikroTik firewall releases too.
- Feature — Add device shows each vendor's logo on its tile, and firewalls can now be SonicWall, Sophos, Check Point, Juniper SRX, pfSense, OPNsense, MikroTik or Barracuda, read over SNMP with their logs. Cisco Meraki MX and UniFi gateways are listed under Firewall with clear names.
- Fix — Long vendor names such as Palo Alto Networks no longer spill out of their tile.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest test_firewall_vendors, test_threat_intel, test_uptime, test_app, test_connectors after the merge.

## 2026-12-19 · Claude · Site connectors accept DHCP/DNS agents on TCP 6516

- Branch `claude/project-thread-1x687q` · base is the merge of `3ff71a4` · tip is the commit adding this entry. Local and on the dev server only.
- Feature — Site connectors now listen for DHCP/DNS agents on TCP 6516 (TLS) and relay their pairing, leases and DNS names to Stratum. Connectors get this with their next automatic update.
- How — `dhcp_role` is in `connector_runtime.EXTRA`, `Dockerfile.connector`, `site_install.BUNDLE` and `package_connector.FILES`. `connector.agent_listener` starts `dhcp_role.Listener` with the receiver's TLS context (the certificate Stratum pins in setup codes), `site_receiver.inside` as the address check and `connector.agent_release` (the running release's signed bundle, rebuilt from `state/releases/<version>`; nothing on trial or from the installed base). `channel` sends `listener.outgoing()` as `message["dhcp"]`, then `delivered` and `apply(jobs["dhcp"])`. `CONNECTOR_AGENTS=off` turns the listener off; `CONNECTOR_AGENT_PORT` moves it. Compose publishes `${AGENT_PUBLISH}:6516`, which `install-site.sh` sets to `0.0.0.0:6516` when the port is free.
- API and data — none.
- Migrations — none (068 came with the merge).
- Checks — pytest test_client_identity (bundle rebuilt from disk, nothing on trial), test_connectors, test_connector_updates, test_site_install; ruff.
- Watch — A Windows connector installed from MSI 0.6.1 listens after the update, but Windows Firewall has no inbound rule for 6516 until the next MSI. An existing Docker site publishes 6516 only after `AGENT_PUBLISH` is added to its `.env` (install.sh adds it on the next run).
- Next — MSI: role choice (Site connector or DHCP/DNS agent), `dhcp_role.pair` at setup, `run_agent` as the service, firewall rule, tray status; Sites › Connectors button and download.

## 2026-12-19 · Claude · Merge: DHCP/DNS agent pushes to the on-site connector

- Branch `claude/project-thread-1x687q` · merge of `3ff71a4` (cloud threads) into the dev-server line.
- Feature — The DHCP/DNS agent is now a role of the Stratum Site Connector installer: on a Windows DHCP or DNS server it sends leases, client classes and DNS names to the site connector on the same network, which passes them to Stratum. The DHCP server needs no internet access.
- Feature — DHCP/DNS agents are added with a one-time setup code that works for 24 hours; a new code stops the old agent at once.
- Fix — A relayed DHCP packet no longer replaces the DHCP server shown as a client's source in the drill-down.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest test_client_identity and test_app after the merge.

## 2026-12-19 · Claude · Merge: CVEs from open, keyless sources

- Branch `claude/project-thread-1x687q` · merge of `919581f` (cloud threads) into the dev-server line.
- Fix — Switches and firewalls on releases newer than NVD's product list showed no CVEs because NVD answered nothing for them. Stratum now asks again by version range, and the device says how it was matched, so a zero means no published CVE affects that release.
- Feature — The CVEs page checks Cisco's public security advisories (CSAF) for IOS XE, Catalyst 9800, IOS, NX-OS, ASA and FTD, and Palo Alto's public advisories for PAN-OS, with no account or key. The NVD key and Cisco openVuln client moved into a collapsed optional section.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest test_threat_intel, test_app and node --check cves.js after the merge.

## 2026-12-19 · Claude · Merge: FortiGate routing over the REST API

- Branch `claude/project-thread-1x687q` · merge of `2281f14` (cloud threads) into the dev-server line.
- Feature — A FortiGate can take a read-only REST API token under Devices, Edit. With it, Network › Routing shows the full routing table with BGP and OSPF neighbors; without it Stratum keeps reading what the firewall publishes over SNMP.
- Fix — Firewall device panels no longer show the Port security box or port-security filters, and say firewall where they said switch.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest test_firewall_vendors, test_snmp_query, test_app, test_connectors and test_console_setup after the merge.

## 2026-12-19 · Claude · The terminal opens without a key step

- Branch `claude/project-thread-1x687q` · base `a1e8004` · tip is the commit adding this entry. Local and on the dev server only.
- Fix — The switch terminal no longer stops at "Read SSH key". When Configure-mode console is off, a platform administrator gets one Turn on configure mode button in the terminal and the console opens right after.
- Fix — Apply to switch now works on a switch whose console was set up as read-only: it moves to configure access by itself and keeps the pinned SSH key.
- How — `switch.js openConsole`: `lacking()`, the off branch posts `settings/device-writes` `{enabled:true,name:"console"}` (platform administrators only, as before), `console-setup/auto` is called with `{configure:true}` when a plan needs it or nothing usable is saved; `setup()` reads the key by itself and is reached only through a link. `api.console_auto` takes `ConsoleAuto.configure` and updates an Observe row to Configure with the monitoring login.
- API and data — `POST /devices/{uid}/console-setup/auto` accepts `{"configure": true}`. The setting stays off by default.
- Migrations — none.
- Checks — pytest test_console_setup, test_console_relay; node --check. Not clicked through in a signed-in browser.

## 2026-12-19 · Claude · Merge: Cisco Meraki, firewall routing and interface bandwidth

- Branch `claude/project-thread-1x687q` · merge of `1e366a2` and `a5d0ada` (cloud threads) into the dev-server line.
- Feature — Add device › Cisco Meraki adds a Meraki organization with a Dashboard API key. Every MS switch and MX security appliance in it appears on Devices with its status, firmware, switch ports (state, speed, PoE, VLAN, name and Meraki's port warnings) or MX uplinks and warm spare, and wired clients on Clients. Devices go to the site named like their Meraki network.
- Feature — Open Meraki dashboard alerts become issues on the switch, appliance or organization they name, and close when Meraki resolves them.
- Feature — Meraki syslog is understood: port up and down, spanning tree, blocked DHCP servers, 802.1X failures, Auto VPN peers, uplink failover, VRRP and power supplies. An MX inside its site's networks is registered for Firewall logs.
- Feature — Network › Routing shows firewalls' routing tables and their BGP and OSPF neighbors, read over SNMP during the normal poll. A table the firewall does not publish shows as Unavailable.
- Feature — Network › Interfaces has a Traffic column with receive and transmit rates, and firewall interfaces show their IP addresses under Network.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Migrations — 063 comes with the merge.
- Checks — pytest test_meraki, test_firewall_vendors, test_registry, test_snmp_query, test_app, test_console_setup and test_changeguard after the merge.

## 2026-12-19 · Claude · Full IOS XE releases, Cisco advisories that download, CVEs for eight more firewalls

- Branch `claude/threat-intel-csaf` · base `fef1c67` (`claude/project-thread-1x687q`) · tip is the commit adding this entry; merged into `claude/project-thread-1x687q`. The dev server's CVE refresh showed IOS XE 26.2 and Catalyst 9800 17.18 as not checked ("Needs the full release ... not the train") and Cisco's CSAF download failing with HTTP 403.
- Fix — Catalyst switches and 9800 controllers report their full running release (17.9.4a, 26.2.1) instead of the train from the configuration, so their CVEs are checked.
- Fix — Cisco's public security advisories download again; the Cisco site refused Stratum's requests.
- Feature — The CVEs page checks SonicWall, Sophos, Check Point, Juniper SRX, pfSense, OPNsense and MikroTik firewall releases too.
- How — drivers.ios_xe_identity: release from `device-system-data/software-version` ("Version 17.09.04a" → `17.9.4a`), native/version only as fallback; affects every IOS XE/c9800 poll (XE_TABLES regexes still match). threat_intel: CSAF uses `changes.csv` (path, last change), refetches changed advisories, falls back to the yearly listings, follows HTTPS redirects, sends `CSAF_HEADERS` (a standard compatible User-Agent naming Stratum), and explains a 403 in plain words. `PRODUCTS`/`CPE_PART`/`cpe_version` for sonicwall, sophos, checkpoint, srx, pfsense, opnsense, mikrotik (CPE names checked against NVD's CPE dictionary); barracuda in `UNMATCHED` (no NVD product).
- API and data — No API change, no migration. Device `release` for IOS XE is now the full release.
- Checks — test_threat_intel (+ changes.csv, refetch on change, redirect, 403 message, eight firewall CPEs, train message), test_uptime (full release from software-version, 26.02.01 and 17.09.04a), test_platforms, test_routing_ssh, test_wireless, test_compat_matrix, test_connectors (only the known `test_assignment` failure). Not run: live cisco.com download from this container (blocked here), PostgreSQL.
- Next — After deploy, wait one poll so the switches report the full release, then Refresh now on CVEs. If cisco.com still answers 403 from the server's address, set `STRATUM_CISCO_CSAF_URL` to a mirror of the directory.
- Watch — Connector-polled IOS XE sites get the new release text once their connector takes the new drivers.py.

## 2026-12-19 · Claude · More firewall vendors and logos on the vendor tiles

- Branch `claude/firewall-vendors-asa-pan-wg` · base `2281f14` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. Sam asked for logos on the Add device vendor tiles and for Meraki, SonicWall, Sophos, pfSense, OPNsense and other major firewall vendors.
- Feature — Add device shows each vendor's logo on its tile, and firewalls can now be SonicWall, Sophos, Check Point, Juniper SRX, pfSense, OPNsense, MikroTik or Barracuda, read over SNMP with their logs. Cisco Meraki MX and UniFi gateways are listed under Firewall with clear names.
- Fix — Long vendor names such as Palo Alto Networks no longer spill out of their tile.
- How — New platforms `sonicwall`, `sophos`, `pfsense`, `opnsense`, `checkpoint`, `srx`, `mikrotik`, `barracuda` (role firewall, `drivers.SnmpFirewall`, dispatched by sysObjectID). Vendor reads: SonicWall identity, CPU, memory, connections and sonicSAStatTable; Sophos identity, memory, disk and sfosIPSecVpnTunnelTable; Check Point svnVersion, procUsage, memory, fwNumConn and tunnelTable; SRX SPU CPU, memory, flow sessions and st0.N as tunnels; MikroTik version and serial; pf state count. Routing over SNMP applies to all. Syslog: new `_srx` (RT_FLOW) and `_checkpoint` (Log Exporter) parsers; `firewall_logs.VENDORS` gains `checkpoint`, `juniper`. `firewallVendors.vendor(key)` draws tile marks; three Simple Icons paths (SonicWall, Juniper, Dell) live in firewall_vendors.js.
- API and data — Migration 069 adds the eight `device_platforms` rows. `vpn_tunnels.OBSERVED` gains sophos, checkpoint, srx, sonicwall. platforms.js and the docs/drivers.md matrix regenerated.
- Checks — test_firewall_vendors (11 new), test_firewall_logs, test_snmp_query, test_snmp_switch, test_app, test_registry, test_config_save. Add device checked in headless Chrome. OIDs confirmed against published MIB listings for SonicWall statistics, SFOS and fwNumConn; SNWL-COMMON-MIB, Check Point tunnelTable, svnVersion, procUsage and memory, SRX SPU columns, MikroTik and BEGEMOT-PF OIDs are from memory of the MIBs. Sophos status values (0 inactive, 1 active, 2 partial) are likewise unconfirmed. Not run: full suite, any real hardware.
- Watch — Monograms, not logos, for WatchGuard, Sophos, Check Point, Barracuda, Arista, HPE Aruba and SONiC: no freely licensed source. Threat intel has no entries for the new platform keys yet (`srx` is Junos on SRX). Barracuda has no syslog parser or vendor counters.

## 2026-12-19 · Claude · DHCP/DNS agent as a site connector MSI role

- Branch `claude/client-drilldown-dhcp` · base `claude/project-thread-1x687q` · tip is the commit adding this entry. Sam asked for the DHCP/DNS agent to live with the connectors, ship in the connector MSI as a second role, use the connector API, update with the hub and push to the on-site connector instead of the hub.
- Feature — The DHCP/DNS agent is now a role of the Stratum Site Connector installer: on a Windows DHCP or DNS server it sends leases, client classes and DNS names to the site connector on the same network, which passes them to Stratum. The DHCP server needs no internet access.
- Feature — DHCP/DNS agents are added with a one-time setup code that works for 24 hours; a new code stops the old agent at once.
- Fix — A relayed DHCP packet no longer replaces the DHCP server shown as a client's source in the drill-down.
- How — New `dhcp_role.py`: agent link (TLS 1.2+, JSON lines, TCP 6516, certificate pinned from the setup code), `Collector` (changed leases every 2 minutes, all leases and DNS names hourly), `pair`/`run_once`/`run_agent` for the agent, `Listener` for the connector (`outgoing`/`delivered`/`apply`, secrets checked against hashes from the hub, at most 400 queued reports), `release`/`install` callbacks for updates. `client_identity.exchange` handles `message["dhcp"]` from `syslog_intake.accept_from_site` (pairings, reports for agents of the connector's own site) and answers in `jobs["dhcp"]`. Removed `stratum-dhcp-agent.ps1`, the agent download, `/dhcp-servers/{id}/token`, `/dhcp-servers/agent.ps1`, `/dhcp/report` and its Cloudflare Access exemption, and TLS syslog reports from a registered address. The DHCP/DNS agents dialog (`clientDetail.manage()`) moved off Clients so Sites › Connectors can open it.
- API and data — `POST /dhcp-servers` takes `{site,name}` and returns `code` and `setup`; `POST /dhcp-servers/{id}/code`; listing adds `state`, `hostname`, `paired`, `connector` and the site's connectors.
- Migrations — 068: `dhcp_servers` gains `connector`, `pair_expires`, `paired`, `hostname`; the unique address index becomes a plain `(tenant,site)` index.
- Checks — test_client_identity (17) on SQLite and PostgreSQL 16, including pairing and reports through a real `Listener` and `connector_hub.exchange`; test_app, test_firewall_logs, test_syslog, test_deploy, test_connectors, test_connector_updates, test_suspicious, test_wired, test_hardening, test_tunnel, test_redundancy on SQLite. ruff. Not run: Windows, the MSI, full suite.
- Next — Connector work (PC thread): `dhcp_role` in `connector_runtime.EXTRA`, the listener in `connector.py`, port 6516 in compose and site install, the MSI role choice and service, firewall rule, tray status, signed-bundle updates, the Sites › Connectors button. Details in NEXT.md and docs/dhcp-dns-agent.md.
- Watch — Until the connector runs the listener, agents cannot pair; Clients still works from switches and controllers.

## 2026-12-19 · Claude · CVEs with open, keyless sources and true zeros for new releases

- Branch `claude/threat-intel-keyless` · base `2281f14` (`claude/project-thread-1x687q`) · tip is the commit adding this entry; merged into `claude/project-thread-1x687q`. Sam wants the CVEs page on open-source threat intel without API keys, and the dev server showed 0 CVEs for a C9200 on IOS XE 26.2, a 9800 on 17.18 and a FortiGate on 8.0.3.
- Fix — Switches and firewalls on releases newer than NVD's product list showed no CVEs because NVD answered nothing for them. Stratum now asks again by version range, and the device says how it was matched, so a zero means no published CVE affects that release.
- Feature — The CVEs page checks Cisco's public security advisories (CSAF) for IOS XE, Catalyst 9800, IOS, NX-OS, ASA and FTD, and Palo Alto's public advisories for PAN-OS, with no account or key. The NVD key and Cisco openVuln client moved into a collapsed optional section.
- How — threat_intel.py: `_nvd_get` (backoff 30/60/90 s on 403/429/503), `fetch_nvd_range` (`virtualMatchString` + versionStart/End = release) filtered by `covers` (`_vkey` ordering; a bare `*` without a range is not trusted); `nvd:<cpe>` bodies carry `by: release|range`. `refresh_csaf` reads the yearly directory listings at www.cisco.com/.well-known/csaf/<year>/, downloads each new advisory once (up to 250 per refresh, 30 MB cap), `parse_csaf` keeps per CVE the affected releases per family token (`CSAF_FAMILIES`), stored in one row `cisco_csaf` and cached in-process by its stamp. `fetch_pan` stores `pan:<release>` from /api/v1/products/PAN-OS/<release>/advisories. `_scan` merges both; device `note` from `_how`.
- API and data — `/cves` `state.sources` gains `csaf`, `csaf_documents`, `pan`. No migration (existing `threat_intel` rows).
- Checks — test_threat_intel (+ range fallback with exact/range/open criteria, version order, CSAF parse and match incl. a 26.2.1 release with no advisory, cached advisories not refetched, PAN-OS records), test_threat_feeds, test_suspicious, test_app. Not run: live downloads (this container cannot reach NVD, cisco.com or Palo Alto), PostgreSQL.
- Next — After deploy, Refresh now as platform admin. The first refresh downloads up to 250 Cisco advisories (several minutes); later ones fetch only new ones. Check the three devices' notes on the Switches tab.
- Watch — Cisco's CSAF lists no fixed releases. Device release strings must be full (17.18.1, 26.2.1); a train alone still shows "Needs the full release".

## 2026-12-19 · Claude · Cisco Meraki: Dashboard API, syslog and alerts

- Branch `claude/meraki-dashboard` · base `4de3858` (`claude/project-thread-1x687q`) · tip is the commit adding this entry; merged into `claude/project-thread-1x687q`.
- Feature — Add device › Cisco Meraki adds a Meraki organization with a Dashboard API key. Every MS switch and MX security appliance in it appears on Devices with its status, firmware, switch ports (state, speed, PoE, VLAN, name and Meraki's port warnings) or MX uplinks and warm spare, and wired clients on Clients. Devices go to the site named like their Meraki network.
- Feature — Open Meraki dashboard alerts become issues on the switch, appliance or organization they name, and close when Meraki resolves them.
- Feature — Meraki syslog is understood: port up and down, spanning tree, blocked DHCP servers, 802.1X failures, Auto VPN peers, uplink failover, VRRP and power supplies. An MX inside its site's networks is registered for Firewall logs.
- How — New `meraki.py` (hub only): `Dashboard` reads fixed GETs under /api/v1 (organizations, networks, devices, devices/availabilities, devices/statuses, appliance/uplink/statuses, switch/ports/statuses/bySwitch, switch/ports/bySwitch, assurance/alerts, networks/{id}/clients) with Bearer auth, Link-header paging, one 429 retry on Retry-After, and redirects followed by hand only to Meraki hosts. `sync` creates `meraki-ms` / `meraki-mx` children like `unifi_members.sync` (no credentials, `due` never), wired reports, port-flap tracking and `meraki_alert` issues (new kind in issues.py and issues.js). Organization address is stored as `<api host>/<organization>`; `api.Device` and `SwitchCheck` take a string address validated per platform (`device_address`), `tenancy.enrollment_target(cloud=True)` skips address checks, and site/organization network checks skip Meraki rows (`tenancy.NOT_CLOUD`). The hub always polls the organization (`poll.claim`), and `connector_hub.claim_poll` never hands it to a connector. Test connection for Meraki runs on the hub directly. syslog_intake: `meraki.parse_line` before RFC 5424, `meraki.classify`; MERAKI-CLOUD-CONTROLLER-MIB trap names and varbinds, private fields masked; `Directory` includes Meraki children and can file a Meraki trap by devMac. UI: enroll.js Meraki profile (host, organization, API key), app.js `merakiReport` and `merakiMember`, no terminal, wizards or replace for Meraki devices.
- API and data — `POST /devices` and `POST /devices/test-connection` accept `platform: "meraki"` with `address` = API host and `username` = organization ID or name. New platforms `meraki`, `meraki-ms`, `meraki-mx`; capability matrix regenerated (it now also lists FortiOS and Other firewall). Threat intel maps `meraki-mx`; release is the firmware as a version (`wired-18-211-2` → `18.211.2`).
- Migrations — 063 adds the three platforms to `device_platforms`.
- Checks — pytest test_meraki (24: Dashboard-shaped fixtures, paging, 429, redirect refusal, partial reads, org choice, poll creating and retiring children, wired reports encrypted, alerts opening and closing issues, enrollment and test connection through the API, hub claim at a connector site, syslog samples from Meraki's documentation, traps). Full suite on SQLite after rebasing onto `22ad664` (rebased again onto `4de3858`, VPN-only changes): 974 passed, 1 failed (test_log_destinations::test_event_ids, which fails the same way on `22ad664`). Meraki platforms are in `drivers.SAVE_NOT_NEEDED` and `config_save.NOT_NEEDED` (the cloud keeps the configuration). ruff, mypy on the README file list (no new errors), node --check. Not run: a real Meraki organization, PostgreSQL, a browser click-through of the wizard.
- Watch — Cloud SNMP traps are not supported (they need a public receiver); alerts come from the Dashboard API instead. Uptime, port rates and LLDP/CDP are not in the org-wide reads. Clients are read for the first 20 switch networks only. A Meraki member without an IPv4 (no LAN IP, MX without an active uplink) is not listed.
- Next — Check against a real organization (port IDs on stacks and modules, firmware strings, alert titles); Auto VPN peer status (`appliance/vpn/statuses`) for the VPN tunnels page; MR access points.

## 2026-12-19 · Claude · FortiGate routing over the REST API, no port security on firewalls

- Branch `claude/firewall-vendors-asa-pan-wg` · base `1e366a2` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. On Sam's FortiGate-60F SNMP gave 19 IPv4 routes, an empty BGP peer table and no OSPF or IPv6, and the firewall panel showed a Port security box and switch wording.
- Feature — A FortiGate can take a read-only REST API token under Devices, Edit. With it, Network › Routing shows the full routing table with BGP and OSPF neighbors; without it Stratum keeps reading what the firewall publishes over SNMP.
- Fix — Firewall device panels no longer show the Port security box or port-security filters, and say firewall where they said switch.
- How — `drivers.FortiOSRouting` (GET `/api/v2/monitor/router/{ipv4,ipv6,bgp/neighbors,ospf/neighbors}`, bearer header) runs inside `SnmpFirewall.read` when the vendor is Fortinet and a token is stored; a table the API lacks is filled from SNMP. The token is the third line of the stored password (`drivers.api_login`), the HTTPS port is `;https=n` in the username, the certificate pin the usual `;pin=`. The certificate is pinned from the device panel (`POST /devices/{uid}/certificate` now accepts `fortigate`, comparing `latest.api_read.fingerprint`); the token is not sent to an untrusted certificate.
- API and data — `POST /devices/{uid}/edit` gains `api_token`, `api_token_clear`, `api_port` (FortiGate only, 422 otherwise). Samples gain `api_read {state, fingerprint}` (`remote_results.ApiStatus`; states ok, untrusted, changed, denied, unreachable, unavailable). No migration.
- Checks — test_firewall_vendors (4 new: REST routing, fallbacks, login parsing, device edit), test_snmp_query, test_snmp_switch, test_app, test_firewall_logs. node --check app.js, firewall.js, network.js, monitor.js. Response field names (`ip_mask`, `gateway`, `type`, `neighbor_ip`, `remote_as`, `state`) follow the FortiOS monitor API reference, not a capture from hardware. Not run: full suite, a real FortiGate.
- Watch — A site connector still running drivers from before this commit reads the third password line as part of the SNMP privacy password, so SNMP fails until it takes the new release; set the token after connectors have updated. The connector, not the hub, must reach the FortiGate's HTTPS port.

## 2026-12-19 · Claude · Firewall routing and interface bandwidth

- Branch `claude/firewall-vendors-asa-pan-wg` · base `4de3858` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. Sam's FortiGate-60F showed every routing protocol Unavailable ("No collection profile") and no bandwidth or network on Interfaces.
- Feature — Network › Routing shows firewalls' routing tables and their BGP and OSPF neighbors, read over SNMP during the normal poll. A table the firewall does not publish shows as Unavailable.
- Feature — Network › Interfaces has a Traffic column with receive and transmit rates, and firewall interfaces show their IP addresses under Network.
- How — `drivers.SnmpFirewall.routing` (inetCidrRouteTable → ipCidrRouteTable → ipRouteTable, bgpPeerTable, ospfNbrTable), set on by `observe` when routing reads are on and only for `SnmpFirewall` itself (not `SnmpSwitch`). `routing.FIREWALL` profile for fortigate, asa, ftd, panos, watchguard, firewall. Interfaces walk ipAddrTable. Routing page hides Configure, Remote console and SSH wording for firewalls; its selector label is Device.
- API and data — sample ports gain `address`; `remote_results.Port.address`. `_routing` from firewalls uses keys IPv4, IPv6, BGP, OSPF. `GET /devices/{uid}/routing` returns `supported: true` for firewalls. No migration (069 not used).
- Checks — test_firewall_vendors (4 new routing tests), test_snmp_query (firewall driver now reads routing), test_snmp_switch, test_firewall_logs, test_app, test_registry, test_routing_ssh, test_issues. Interfaces and Routing pages checked in headless Chrome. `test_connectors::test_assignment` fails on the base too in this container. Not run: full suite, real hardware.
- Watch — PAN-OS publishes no routing MIBs over SNMP; its routing needs the XML API (follow-up). FortiOS may not publish OSPF-MIB; if the PC thread sees OSPF Unavailable on the 60F, a read-only FortiOS REST token is the next step.

## 2026-12-19 · Claude · Console sessions that survive a dropped connection; port lock and sticky lock

- Branch `claude/project-thread-1x687q` · base `8d5d103` · tip is the commit adding this entry. Local and on the dev server only.
- Feature — The switch console keeps your session when the browser's connection drops. It reconnects by itself within a second, continues the same session on the switch and shows everything the switch sent in the meantime.
- Feature — Lock a port from its details: choose Lock or Sticky lock, how many devices are allowed and what happens when another one connects, review the exact lines, then apply them from the console. Turn off removes the lock.
- Fix — Console sessions now close after 15 minutes without input or four hours in total, instead of 5 and 30 minutes. Opening the console again from the same sign-in takes it over instead of answering that the switch is in use.
- Fix — The console notices a switch that stopped answering within a minute (SSH keepalives) and says why a session ended.
- How — `gateway.Live` owns the SSH process in a background task; the websocket only attaches (`attach`, `detach`, `resume`). Output is numbered and kept in a 256 KiB ring (`REPLAY`); the browser reconnects with `{"ticket","resume":<at>}` and gets what it missed, or `{"resume":false}`. `GRACE` 90 s, `{"bye":true}` ends the session, `supersede` ends the same sign-in's earlier session on `issue`. Limits from `STRATUM_CONSOLE_IDLE_MINUTES` (15) and `STRATUM_CONSOLE_LIMIT_MINUTES` (240); `console_relay.claim` sends `limit` to the connector (`connector.console_limit`). `drivers.console_shell` keepalive 15 s × 4. `switch.js` keeps the ticket and the offset, retries at 0.4/1/2/3/5 s, falls back to a new session. Port lock: `wizard_commands.port_lock_lines`, `workflows.port_lock_plan`, intent `port_security` with `action` lock/sticky/unlock and `maximum`, `violation`, `access`; always reference lines for Apply to switch, never ChangeGuard.
- API and data — Console websocket frames: hello gains `idle`, `limit`, `grace`, `at`, `resumed`, `reset`; `data` frames gain `at`; new `{"resume":false}`; `ended` reasons add `user`, `replaced`, `revoked`, `gone`. `port_security` fields add `maximum`, `violation`, `access`. No table changes.
- Migrations — none.
- Checks — pytest test_app, test_wired, test_changeguard, test_console_relay, test_console_setup, test_network, test_connectors (resume with missed output, reset, bye, take-over, revoke; lock, sticky and unlock lines and refusals); ruff. Soak on the lab Catalyst 9300 from this PC against `gateway.Live` directly (not through the websocket or a connector): 120 commands (median 0.2 s), twelve large outputs totalling 1.2 million characters with the browser side cut 16 times, 70 s away, 4 minutes idle; the client's stream was identical to the switch's. Lock form checked in the offline demo.
- Watch — Resume needs the same API process: after an API or connector restart, or with several API replicas, the terminal opens a new session instead. A closed tab holds the switch for up to 90 s for other administrators. The lock plans were not applied to a real port.
- Next — Soak through the browser and the connector relay once someone is signed in; a browser test for the resume path.

## 2026-12-19 · Claude · Merge: VPN tunnel uptime counted by Stratum

- Branch `claude/project-thread-1x687q` · merge of `4de3858` (cloud threads) into the dev-server line.
- Fix — VPN tunnels from a FortiGate or Palo Alto firewall show how long they have been up, counted from the poll that saw them come up. A tunnel that was already up when Stratum first polled it shows "up at least".
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest over the merged side's tests, test_app and test_connectors after the merge.

## 2026-12-19 · Claude · Merge: configure-mode console follows Device writes

- Branch `claude/project-thread-1x687q` · merge of `22ad664` (cloud threads) into the dev-server line.
- Feature — Settings › Device writes has a Configure-mode console switch, off by default. While it is off, the switch console opens only in Observe mode with its own read-only login.
- Fix — The switch console no longer gives a configure-mode shell with the monitoring login while device writes are off, and Observe no longer uses the monitoring login.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest over the merged side's tests, test_app and test_connectors after the merge.

## 2026-12-19 · Claude · Merge: client drill-down and the DHCP/DNS agent

- Branch `claude/project-thread-1x687q` · merge of `50a99b4` (cloud threads) into the dev-server line.
- Feature — Click any client on Network › Clients to open its drill-down: where it is connected, its addresses and names, what kind of device it likely is and why, suspicious-client findings, and its firewall traffic and DNS lookups for the last 24 hours.
- Feature — Add your Windows DHCP and DNS servers under Network › Clients › DHCP and DNS servers. A small read-only agent reports leases and DNS names over HTTPS or through the site connector, so Clients shows IP addresses, host names and likely device types, and lists clients only the DHCP server knows.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest over the merged side's tests, test_app and test_connectors after the merge.

## 2026-12-19 · Claude · Merge: firewall vendors and the VPN tunnels page

- Branch `claude/project-thread-1x687q` · merge of `a98a161` (cloud threads) into the dev-server line.
- Feature — Add device → Firewall now offers Cisco Secure Firewall ASA, Cisco Secure Firewall Threat Defense (Firepower), Palo Alto Networks and WatchGuard Firebox next to FortiGate. Stratum reads each over SNMP through the site connector: software version, serial, CPU, memory, connections, failover or HA state, remote VPN users and interfaces. Stratum only reads.
- Feature — New Network → VPN tunnels page lists every site-to-site VPN tunnel your firewalls report, with its peer, up or down, how long, traffic and phase 2 count. A tunnel that disappears from a firewall that lists only live tunnels shows as down from that moment, with when it was last up.
- Feature — Firewalls show their vendor's logo on Devices, Firewall logs and VPN tunnels.
- Feature — Firewall logs read WatchGuard Fireware traffic logs.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest over the merged side's tests, test_app and test_connectors after the merge.

## 2026-12-19 · Claude · Connector fixes from the security audit (Windows connector 0.6.1)

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local and on the dev server only.
- Fix — Security: when a site behind Cloudflare Tunnel is rebuilt, the install files it downloads are now signed by the Stratum server and checked before anything runs. Before, only the public certificate of the tunnel protected a script that runs as root.
- Fix — Security: pairing a connector directly now also checks that the server's certificate is a server certificate for the address in the setup code, not just any certificate from the same authority (Windows connector 0.6.1).
- Fix — Security: the server signs a new connector certificate only when a rotation is due or an administrator asked for one, so a copied key cannot rotate itself at will.
- Fix — A flood of SNMP traps with made-up engine IDs can no longer use up the connector's CPU, and an over-long TCP syslog line no longer logs an error.
- How — `connector_link.file_proof`/`check_file` (digest label `file` over path, the request's `X-Stratum-Time` and SHA-256 of the body; headers `X-Stratum-Hub`, `X-Stratum-Proof`), added by `api.site_download` through `connector_hub.tunnel_proof` and required by `connector_enroll.fetch` in tunnel mode. `connector_link.is_hub` (issuer, validity, end entity, serverAuth, name) used by `connector_enroll.exchange`. `connector_hub.rotate` requires `connectors.rotation_due`. `snmp_trap.localized_key` caches the password stretch per (password, protocol). `site_receiver.stream` catches `asyncio.LimitOverrunError`. Status of all eight audit findings is in docs/security.md.
- Checks — pytest test_tunnel (signed fetch end to end, then tampered body, replayed timestamp, other path, other host, missing and bad proof all refused), test_connector_rotation (unrequested renewal ignored), test_site_install, test_connector_setup, test_connectors, test_syslog, test_snmp_query, test_connector_updates, test_certificates.
- Watch — A Docker site built before this commit fetches with its old image, which does not check the signature; it gains the check after its next rebuild. Findings 3, 4 and 7 are open and need Sam's decisions.

## 2026-12-19 · Claude · Merge: security audit of the hub, Microsoft 365 certificate sign-in

- Branch `claude/project-thread-1x687q` · merge of `5286229` (cloud threads) into the dev-server line.
- Feature — Microsoft 365 sign-in can use a certificate instead of a client secret: Stratum creates and keeps the key, you upload the certificate to the app registration, and the next certificate can be added before switching so sign-in never stops.
- Fix — Microsoft 365 and OpenID Connect sign-in now also check the token's issue time, authorized party, type and key size, and the Microsoft tenant when it was entered as a domain name.
- Fix — AI connections set by organization administrators and status webhooks can no longer reach the server's own loopback services or cloud metadata addresses.
- Fix — Monitor-only accounts no longer see client addresses, DNS lookups or DHCP leases on the Firewall page, and viewers see masked MAC addresses.
- Fix — Moving a device to another site cancels its scheduled restarts and software updates, queued save and console login.
- Fix — A save to startup queued before the setting was turned off is no longer sent, and a recovery code can no longer be used twice at the same moment.
- Fix — Console setup and firmware image uploads need an organization administrator.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest over the merged side's tests, test_app and test_connectors after the merge.

## 2026-12-19 · Claude · Optional DHCP listener in the site connector

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local and on the dev server only.
- Feature — A site connector can listen for client DHCP requests copied to it by a second `ip helper-address`, so Stratum can learn client hostnames and device fingerprints without access to the DHCP server. It never answers, and it is off until `dhcp` is added to the connector's `CONNECTOR_INTAKE`. See docs/connectors.md.
- How — `site_receiver.py`: intake kind `dhcp` (UDP, default port 6767, `dhcp=67` in `CONNECTOR_INTAKE_PORTS` on a native host). `Intake.dhcp` accepts only Ethernet BOOTREQUESTs of 240 to 1500 bytes with the DHCP magic cookie from senders inside the management ranges, and queues `<134>1 - - stratum-dhcp-packet - - - ` + base64(packet) as a syslog record with the relay as source, which the hub's `client_identity.packet` (clients/DHCP thread) parses. Counted as `dhcp` in the intake status.
- Checks — pytest test_syslog (new `test_dhcp_listener_forwards_client_requests`). Not run against a real relay, and the hub parser was not on this branch yet.
- Watch — The Windows MSI opens no firewall rule for UDP 67 and has no setting for it; on Windows it needs the `CONNECTOR_INTAKE` and `CONNECTOR_INTAKE_PORTS` system environment variables and a manual rule. A relay that sources packets from an address outside the site's management networks is dropped (counted under "outside management ranges").

## 2026-12-19 · Claude · Merge: threat intelligence feeds

- Branch `claude/project-thread-1x687q` · merge of `313a43e` (cloud threads) into the dev-server line.
- Feature — Suspicious clients checks firewall traffic and DNS lookups from the last 7 days against open threat feeds: Spamhaus DROP and DROPv6, abuse.ch Feodo Tracker, Emerging Threats compromised hosts, and with a free abuse.ch key URLhaus and ThreatFox. Clients that reach a listed address or domain, listed addresses that connect in, and managed switches or firewalls that talk to one are flagged, with the list, what it lists and a VirusTotal link. Optional VirusTotal lookups of the most-reached destinations.
- Feature — The CVEs page also checks firewall firmware (FortiOS, PAN-OS, Cisco ASA and FTD, WatchGuard Fireware) and, with a free Cisco openVuln API client, Cisco's own advisories with first fixed releases for IOS XE, IOS, NX-OS, ASA and FTD.
- Fix — Refreshing the shared CVE data now needs a platform administrator; any organization's administrator could start it before.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest over the merged side's tests, test_app and test_connectors after the merge.

## 2026-12-19 · Claude · Merge: real Microsoft and Google logos, Connector traffic page

- Branch `claude/project-thread-1x687q` · merge of `bb86a33` (cloud threads) into the dev-server line.
- Feature — Microsoft 365, Teams, Outlook, OneDrive, Azure, Gmail, Google Search, Netflix, YouTube, Private Internet Access and about 40 other applications now show their full-colour logo in Internet traffic and firewall views. CDK Global is recognised by its hosts and app names.
- Feature — New Administration → Connector traffic page: ranks every site and connector by data sent, log lines, SNMP traps, firewall logs and device results over the last hour to 7 days, names the loudest site and what makes it loud, and charts it per 10 minutes.
- How — Merge commit only: both sides' entries follow below unchanged. The generated release files are rebuilt from this side's history, so the lines above repeat the merged features for the public notes.
- Checks — pytest over the merged side's tests, test_app and test_connectors after the merge.

## 2026-12-19 · Claude · Merge: organizations with administrators, switches over SNMP, VLAN switch choice

- Branch `claude/project-thread-1x687q` · merge of `e7752b0` (cloud threads) into the connector work. Migration 064 arrives with it.
- Feature — Any switch can be added over SNMP: Add device offers an SNMP entry under Cisco, Arista, Dell, HPE Aruba and Juniper next to the API one, and Other → Any switch for every other vendor. Stratum reads its name, model, serial, software version, ports with link state, speed, traffic and access VLAN, trunks, LLDP neighbors and learned MACs from standard MIBs, with SNMPv3 (authentication and AES privacy) or SNMPv2c. It only reads. See docs/snmp-switches.md.
- Feature — The site-wide VLAN wizard lets you choose the switches: all start included, clear any to leave them out (or Clear all, then tick the ones you want). Left-out switches get no lines, cannot own the gateway and are named in the review.
- Feature — Add organization takes an optional first administrator (new account with a password, or an existing account), created in the same step. The Organizations list shows each organization's administrators and has **Add administrator** on every row for platform administrators, without switching organization.
- How — Merge commit only: the two sides' entries follow below unchanged. The generated release files were rebuilt from this side's history, so the features above are repeated here to keep them in the public notes.
- Checks — pytest test_snmp_switch, test_tenant_isolation, test_workflows, test_registry, test_connectors, test_connector_setup, test_app, test_snmp_query, test_firewall_logs after the merge.

## 2026-12-19 · Claude · Connector security review, protocols and dependencies

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry.
- Feature — New page in the documentation: how site connectors authenticate to the server, every protocol and port they use, their dependencies, and the result of a security review of the Windows connector.
- How — `docs/connector-security.md`, linked from `docs/README.md`. No code change.
- Checks — `pip-audit -r requirements-connector.txt` (cryptography 50.0.2, websockets 17.3, asyncssh 2.24.2, httpx 0.29.0): no known vulnerabilities. On the lab PC with MSI 0.6.0 installed over 0.5.0: pairing kept, service Running as LocalService with quoted path and restart-on-failure 5 s/30 s/60 s, `Site` folder denied to a standard user, tray restarted by the installer, connector now reports launcher API 2. A requested certificate rotation through the Cloudflare tunnel completed in about a second (new fingerprint, 45-day expiry, link back up). Before the upgrade the link had stayed up 87 minutes without a drop.
- Watch — Not tested: a reboot of the lab PC, killing the service process to watch Windows restart it (needs elevation), and a full remote uninstall (it would unpair the lab's only connector). The MSI is unsigned.

## 2026-12-19 · Claude · Windows connector 0.6.0: recovery, tray, clean removal, plain errors

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry.
- Feature — Windows site connector 0.6.0. Windows now restarts the connector service by itself if it ever stops unexpectedly, and the service restarts its own work after an internal failure instead of staying down until someone signs in.
- Feature — Uninstalling a connector from Stratum now finishes cleanly on the Windows computer: the service deletes its key, the tray icon says the connector was removed and offers **Remove from this computer**, and removing the app also removes the site's pairing, keys and downloaded updates.
- Feature — Organization administrators can use **Sites → Download connector**, not only platform administrators. The downloads hold no pairing code or key.
- Fix — The tray icon kept running the previous version after an upgrade, so it could show an outdated status until the next sign-in. The installer now closes it before replacing files and shows it again when it finishes.
- Fix — Connector setup explains a failed connection in a plain sentence (name not found, no answer on TCP 443, connection refused, HTTPS inspection or a wrong clock, a used or expired setup code, Cloudflare blocking the path) instead of "Pairing failed (ConnectionRefusedError)".
- How — `windows/installer.py`: `CloseTray` (taskkill of non-service StratumConnector.exe before InstallValidate), `ShowTray` after InstallFinalize, `SvcRecover`/`SvcRecoverFlag` (`sc failure` restart 5 s/30 s/60 s, reset daily), `ForgetSite` (`rd /s /q Site` on full removal only). `SiteService.SvcDoRun` loops with backoff; `connector.run` treats an unexpected error in one session as "retrying" (but lets `runtime.Restart` through). `connector_enroll.problem()` maps exception kinds to sentences and never shows the exception text; the Windows setup uses it for pairing and the connection test. key.pem and cert.pem get DELETE for the service SID on the next save. `/connectors/downloads` and `/connectors/download/*` need `require_admin` without `platform=True`.
- Checks — pytest test_connectors, test_connector_setup (new `test_connection_problems_are_plain_sentences`), test_connector_rotation, test_tunnel, test_connector_updates, test_site_install, test_certificates on Windows: all pass except `test_site_identity_store_confirm_and_revert`, which asserts POSIX mode 0600 and fails on Windows before this change too. MSI built with `python windows/build.py` (CPython 3.12.10, PyInstaller 6.22.3).
- Watch — Installs older than 0.6.0 keep key.pem after a remote uninstall until the app is removed (the hub has already revoked it). The MSI in the repository root must be rebuilt whenever `windows/` changes.

## 2026-12-19 · Claude · VPN tunnel uptime for FortiGate and Palo Alto

- Branch `claude/firewall-vendors-asa-pan-wg` · base `4de3858` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. On the dev server the FortiGate's three tunnels had no uptime: FORTINET-FORTIGATE-MIB has no tunnel uptime object (fgVpnTunTable and fgVpn2TunTable carry only lifetime and timeout settings, per Fortinet's SNMP tip for IPsec monitoring), and PAN-OS tunnel interfaces have none either.
- Fix — VPN tunnels from a FortiGate or Palo Alto firewall show how long they have been up, counted from the poll that saw them come up. A tunnel that was already up when Stratum first polled it shows "up at least".
- How — `vpn_tunnels.sync` stores `uptime` as now − `since` when the device sends none; `listing` recomputes it at read time for `OBSERVED` platforms (fortigate, panos, firewall) and adds `uptime_observed` and `uptime_at_least`. Existing rows on the dev server need no migration. ASA, FTD and WatchGuard keep the device's own value.
- API and data — `GET /vpn/tunnels` items gain `uptime_observed`, `uptime_at_least`. No migration.
- Checks — test_firewall_vendors (new `test_fortigate_uptime_is_counted_from_polls`), test_firewall_logs, test_app. node --check vpn.js. Not run: full suite, a real FortiGate.

## 2026-12-19 · Claude · Configure-mode console follows Device writes

- Branch `claude/console-device-writes` · base `50a99b4` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. Sam chose, from the security audit, that configure-mode consoles require the Device writes setting.
- Feature — Settings › Device writes has a Configure-mode console switch, off by default. While it is off, the switch console opens only in Observe mode with its own read-only login.
- Fix — The switch console no longer gives a configure-mode shell with the monitoring login while device writes are off, and Observe no longer uses the monitoring login.
- API and data — `write_settings` name `console` (`config_save.WRITE_NAMES`). `GET /devices/{uid}/access` adds `blocked` and `configure_allowed`. `console-setup` refuses `configure` while off and `observe` without its own login (409); `console-setup/auto` refuses while off. Saved configure grants stop while off and return when it is turned on. `STRATUM_CONSOLE_GRANTS` file grants unchanged. No migration.
- Checks — test_console_setup (new `test_configure_console_follows_device_writes`), test_console_relay, test_console_grants, test_routing_ssh, test_app, test_hardening, test_offboard on SQLite; `node --check` switch.js, settings.js; Settings › Device writes checked in headless Chrome. `test_config_save::test_registry_matches_calls` (fortigate) still fails on the base. Not run: PostgreSQL, browser suite.
- Watch — Existing installs lose configure consoles after this update until a platform admin turns the switch on; Observe grants saved with the monitoring login need a read-only login entered again.

## 2026-12-19 · Claude · Client drill-down and Windows DHCP/DNS agent

- Branch `claude/client-drilldown-dhcp` · base `claude/project-thread-1x687q` · tip is the commit adding this entry. Sam asked for a drill-down section in Clients and a DHCP/DNS server agent for accurate client IPs, host names and DHCP fingerprinting.
- Feature — Click any client on Network › Clients to open its drill-down: where it is connected, its addresses and names, what kind of device it likely is and why, suspicious-client findings, and its firewall traffic and DNS lookups for the last 24 hours.
- Feature — Add your Windows DHCP and DNS servers under Network › Clients › DHCP and DNS servers. A small read-only agent reports leases and DNS names over HTTPS or through the site connector, so Clients shows IP addresses, host names and likely device types, and lists clients only the DHCP server knows.
- API and data — `GET/POST /dhcp-servers`, `POST /dhcp-servers/{id}/token`, `POST /dhcp-servers/{id}/remove`, `GET /dhcp-servers/agent.ps1` (administrators); `POST /dhcp/report` (agent bearer token `sdhcp_…`, SHA-256 hash stored, throttled, exempt from Cloudflare Access like `/stratum/`); `GET /clients/identities?site=`; `POST /clients/detail {site, mac|ip}` (POST keeps addresses out of URLs; viewers by IP only, shortened MACs). `syslog_intake.accept_from_site` routes `stratum-dhcp` lines (only from a registered server address) and `stratum-dhcp-packet` records (base64 client DHCP packets) to `client_identity.split`. New root files `client_identity.py`, `clientdetail.js`, `stratum-dhcp-agent.ps1` (Dockerfile, .dockerignore, api routes, index.html, test_app). Offline demo answers `clients/identities` and `clients/detail`.
- Migrations — **065** `dhcp_servers`, `client_identities`, `client_dns_names` (number assigned by the coordinator).
- Checks — `test_client_identity.py` (15) on SQLite and PostgreSQL 16; test_app, test_firewall_logs, test_connectors, test_syslog, test_deploy, test_suspicious, test_wired, test_events, test_hardening on SQLite; test_firewall_logs and test_syslog on PostgreSQL. Headless Chrome: offline demo at 1440 and 390 px (list, drill-down) and a local server (add server, token, report, error text, agent download). Agent parsed with PowerShell 7; its TLS syslog path (pin on first use, pinned, wrong pin refused) run against `site_receiver.Intake` and its HTTPS path against the API on Linux. ruff check/format on changed Python, `node --check` on changed JS. Not run: a Windows DHCP server, Docker image smoke, Helm.
- Next — Pilot the agent on Sam's DHCP/DNS server. Connector thread: a passive UDP 67 listener in `site_receiver.py` that forwards client DHCP packets as `<134>1 - - stratum-dhcp-packet - - - <base64>` would add option 55 fingerprints (hub side done and tested).
- Watch — Firewall, threat-intel and connector threads touch `syslog_intake.py`, `firewall_logs.py` and `suspicious.py`; this branch only adds one call in `accept_from_site` and reads firewall tables and `suspicious.evaluate`.

## 2026-12-19 · Claude · Cisco ASA and FTD, Palo Alto and WatchGuard firewalls, VPN tunnels and vendor logos

- Branch `claude/firewall-vendors-asa-pan-wg` · base `5286229` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. Sam asked for Cisco ASA/FTD, Palo Alto and WatchGuard support with syslog and SNMP, logos for every firewall vendor, and a place under Network that shows every VPN tunnel and its status, polled from the firewalls.
- Feature — Add device → Firewall now offers Cisco Secure Firewall ASA, Cisco Secure Firewall Threat Defense (Firepower), Palo Alto Networks and WatchGuard Firebox next to FortiGate. Stratum reads each over SNMP through the site connector: software version, serial, CPU, memory, connections, failover or HA state, remote VPN users and interfaces. Stratum only reads.
- Feature — New Network → VPN tunnels page lists every site-to-site VPN tunnel your firewalls report, with its peer, up or down, how long, traffic and phase 2 count. A tunnel that disappears from a firewall that lists only live tunnels shows as down from that moment, with when it was last up.
- Feature — Firewalls show their vendor's logo on Devices, Firewall logs and VPN tunnels.
- Feature — Firewall logs read WatchGuard Fireware traffic logs.
- How — drivers.py `SnmpFirewall.read` picks the vendor by sysObjectID (`VENDORS`) and calls `fortinet`, `cisco`, `paloalto` or `watchguard`; each returns a tunnel list as `_vpn` (FortiGate fgVpnTunTable by phase 1; ASA/FTD cikeTunnelTable + cipSecTunnelTable HC bytes; WatchGuard wgIpsecTunnelTable by peer, Kbytes; PAN-OS `tunnel.N` interfaces because it has no IPsec SA table in SNMP). `remote_results.Tunnel`, `Switch.vpn` (alias `_vpn`, max 500), `Health.tunnels_down`, `remote_users`, `ha_role` (defaults None, so older connectors still validate). `poll.record` pops `_vpn` and calls `vpn_tunnels.sync` in a savepoint after a successful poll only; a tunnel known as up and missing from the list turns down; down tunnels not up for 14 days are deleted. `GET /vpn/tunnels?site=` (monitor-only accounts get no peer addresses). New `vpn.js` (`operationsPages.vpn`), `firewall_vendors.js` (`firewallVendors.badge`, logos from app_logos.js, initials for WatchGuard, SonicWall, Sophos, Meraki). Platforms `asa`, `ftd`, `panos`, `watchguard` (role firewall, POLL), `platforms.is_firewall`; routing skips any `SnmpFirewall` subclass; config_save marks firewalls not_needed; `firewall_logs.LOG_FORMAT` sets the syslog format when a firewall is added on Devices; `_watchguard` parser (msg_id 3000-/3001-).
- API and data — `GET /vpn/tunnels`. Device results may carry `_vpn` (never stored in `latest` or samples).
- Migrations — **061** (`asa`, `ftd`, `panos`, `watchguard` in `device_platforms`; `firewall_tunnels`). 062 is reserved for this thread and unused.
- Checks — new test_firewall_vendors.py (12: each vendor's read through `normalize`, FTD release, unknown vendor, bad tunnel refused, WatchGuard syslog, logo coverage, poll → tunnels → down → stale → page). Full root pytest on SQLite: see the commit; `test_log_destinations::test_event_ids` fails on the base too (`console` events have no range). Chrome run of the console with seeded tunnels for all four vendors: VPN tunnels page and Devices cards drawn, no page errors. Not run: PostgreSQL, Docker smoke, any real firewall.
- Watch — Every OID comes from the vendors' MIB definitions and is tested only against simulated answers. First things to confirm on hardware: ASA `cfwConnectionStatValue.40.6` and `cfwHardwareInformation` "(this device)" text, FortiGate `fgVpnTunEntStatus` 1=down 2=up, WatchGuard `wgIpsecTunnelAccSecs` as tunnel age, PAN-OS tunnel interface state with and without tunnel monitor. Changes in drivers.py reach connectors through the normal release.
- Next — Raise an issue (and alert) when a tunnel goes down; ASA remote-access sessions per user; PAN-OS XML API for real IPsec SA state.

## 2026-12-19 · Claude · Security audit of the hub and Microsoft 365 certificate sign-in

- Branch `claude/security-audit-m365` · base `313a43e` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. Sam asked for a full security audit of hub and agents with obvious issues fixed, hardened Microsoft 365 sign-in, and a list of protocols and dependencies. Findings and what changed: docs/security.md "December 19, 2026 audit"; protocols: new docs/protocols.md.
- Feature — Microsoft 365 sign-in can use a certificate instead of a client secret: Stratum creates and keeps the key, you upload the certificate to the app registration, and the next certificate can be added before switching so sign-in never stops.
- Fix — Microsoft 365 and OpenID Connect sign-in now also check the token's issue time, authorized party, type and key size, and the Microsoft tenant when it was entered as a domain name.
- Fix — AI connections set by organization administrators and status webhooks can no longer reach the server's own loopback services or cloud metadata addresses.
- Fix — Monitor-only accounts no longer see client addresses, DNS lookups or DHCP leases on the Firewall page, and viewers see masked MAC addresses.
- Fix — Moving a device to another site cancels its scheduled restarts and software updates, queued save and console login.
- Fix — A save to startup queued before the setting was turned off is no longer sent, and a recovery code can no longer be used twice at the same moment.
- Fix — Console setup and firmware image uploads need an organization administrator.
- API and data — `POST /settings/authentication/{provider}/certificate` `{activate}` (platform admin). SSO connections gain `credential` (`secret`|`certificate`), and the settings response `client_certificate` / `next_certificate` (public certificate only). Key in the encrypted SSO secret as `<id>#key` / `<id>#next`. `security.internal_target()` for outbound address checks. No migration (069 stays unclaimed).
- Checks — full root pytest on SQLite (see the commit), new test_sso cases (certificate assertion verified PS256 / x5t#S256, rotation, iat/azp/tid refusals, key-refresh throttle), ruff on changed files, `node --check` on changed JS, the new setup step checked in headless Chrome, `pip-audit` on both requirements files (clean). `test_config_save::test_registry_matches_calls` (fortigate) fails on the base branch too. Not run: PostgreSQL, Docker smoke, Helm, a real Entra tenant.
- Next — Sam to decide whether configure-mode consoles follow Settings › Device writes. Connector findings (docs/security.md, list of 8) go to the connector thread; nothing under connector*, site_* or windows/ was changed. The operations.js connector-state label escape was left for that thread.
- Watch — Test a real Entra app registration with the uploaded certificate before switching an active method. `ai_review.check_url` now refuses loopback for the legacy per-organization AI connection; a central Local AI server still accepts it.

## 2026-12-19 · Claude · Real threat intel for CVEs and suspicious clients

- Branch `claude/threat-intel-feeds` · base `bb86a33` (`claude/project-thread-1x687q`) · tip is the commit adding this entry; merged into `claude/project-thread-1x687q`. Sam asked for actual threat intel behind the CVEs tab, open-source feeds (Spamhaus, abuse.ch, VirusTotal) compared against client traffic in Suspicious clients, and warnings on devices that reach flagged platforms.
- Feature — Suspicious clients checks firewall traffic and DNS lookups from the last 7 days against open threat feeds: Spamhaus DROP and DROPv6, abuse.ch Feodo Tracker, Emerging Threats compromised hosts, and with a free abuse.ch key URLhaus and ThreatFox. Clients that reach a listed address or domain, listed addresses that connect in, and managed switches or firewalls that talk to one are flagged, with the list, what it lists and a VirusTotal link. Optional VirusTotal lookups of the most-reached destinations.
- Feature — The CVEs page also checks firewall firmware (FortiOS, PAN-OS, Cisco ASA and FTD, WatchGuard Fireware) and, with a free Cisco openVuln API client, Cisco's own advisories with first fixed releases for IOS XE, IOS, NX-OS, ASA and FTD.
- Fix — Refreshing the shared CVE data now needs a platform administrator; any organization's administrator could start it before.
- How — New `threat_feeds.py` (download, parse, `Index` with per-feed CIDR bisect and parent-domain match, `scan` over `firewall_flows`/`firewall_dns`, own worker in poll.py every 12 h). suspicious.py rules `threat_destination`, `threat_domain`, `threat_inbound`, `device_threat` (internal address = a device's management address); clients named from `firewall_leases`/`firewall_names`. threat_intel.py: `PRODUCTS` for fortigate/fortios, panos, asa, ftd, watchguard (keys agreed with the firewall thread), `CPE_PART` (ASA/FTD are `a`), `UNMATCHED` for meraki/meraki-mx/meraki-ms; `fetch_psirt*` and a `psirt:<os>:<version>` cache merged in `_scan` (`advisory`, `vendor_fixed`). Docs: new docs/threat-intel.md, cves.md, suspicious-clients.md.
- API and data — `GET /suspicious/feeds`, `POST /suspicious/feeds/refresh` (platform admin), `POST /suspicious/feeds/settings` `{disabled, abuse_key, vt_key, vt}` (platform admin). `POST /cves/settings` takes `psirt_id`/`psirt_secret`. `/cves` state has `psirt`, `sources.psirt`; findings may have `advisory`, `vendor_fixed`. `/cves/refresh` is platform-admin only. Feeds and keys live in existing `threat_intel` rows (`feed:<id>`, `vt`, `_feeds_state`, `_abuse_key`, `_vt_key`, `_psirt_key`; keys encrypted with the vault).
- Migrations — none. 066 was reserved for this work and is unused.
- Checks — new test_threat_feeds (parsers, index, refresh with mocked downloads, findings incl. managed device, expected, feed off, key never in errors, platform-admin refresh), test_threat_intel (+ firewall CPEs, PSIRT merge), test_suspicious, test_firewall_logs, test_delegation; full SQLite suite 906 passed, 18 skipped, 5 failed; the same 5 fail on the base commit (fortigate registry and generated docs, test_assignment log record, test_event_ids console destination). Suspicious clients page checked in Chrome with seeded data, no page errors. Not run: PostgreSQL, Docker smoke, Helm, live downloads (this container cannot reach the feed hosts).
- Next — On the dev server: allow outbound to www.spamhaus.org, feodotracker.abuse.ch, rules.emergingthreats.net (and urlhaus-api/threatfox-api.abuse.ch, www.virustotal.com with keys), refresh feeds as platform admin, and confirm counts. Confirm a FortiGate's release string matches (`v7.x.y,buildNNNN`).
- Watch — The firewall/Meraki thread must keep platform keys `fortigate`, `panos`, `asa`, `ftd`, `watchguard`, `meraki-mx`, `meraki-ms`, or update `threat_intel.PRODUCTS`/`PSIRT_OS`. abuse.ch made keys mandatory for its APIs in 2025; Feodo's recommended list is fetched without one but sends the key when saved.

## 2026-12-19 · Claude · Real Microsoft and Google logos, Connector traffic page

- Branch `claude/app-icons-connector-traffic` · base `e7752b0` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. Sam asked for an enhanced application icon database (Netflix, CDK, Teams, Office 365 with the real Microsoft logo, Gmail, Google Search, Private Internet Access) and a view of which site's connector makes the most noise.
- Feature — Microsoft 365, Teams, Outlook, OneDrive, Azure, Gmail, Google Search, Netflix, YouTube, Private Internet Access and about 40 other applications now show their full-colour logo in Internet traffic and firewall views. CDK Global is recognised by its hosts and app names.
- Feature — New Administration → Connector traffic page: ranks every site and connector by data sent, log lines, SNMP traps, firewall logs and device results over the last hour to 7 days, names the loudest site and what makes it loud, and charts it per 10 minutes.
- How — `app_logos.py` (developer tool, not shipped) appends `appColourLogos` (name → complete SVG) to `app_logos.js` from SVG Logos (gilbarbara, CC0) and Simple Icons (CC0); `app_icons.js` prefers it and draws it as an `<img>` data URL. Microsoft's own product icons are diagram-only licensed and not used. See docs/application-logos.md. Traffic: `hub_traffic.py` counts each exchange from `syslog_intake.accept_from_site` (one upsert in the exchange's transaction); `traffic.js` page `connector-traffic` (org page, no site picker). See docs/connector-traffic.md.
- API and data — `GET /traffic/connectors?hours=&site=` (any signed-in user, scoped). New asset `/traffic.js` (api.py, index.html, Dockerfile, .dockerignore, test_app).
- Migrations — **067** `connector_traffic` (assigned by the coordinator; 061–071 are spread over parallel threads).
- Checks — test_hub_traffic (new, incl. Node resolution of names/hosts), test_syslog, test_firewall_logs, test_connectors, test_app, test_tunnel, test_redundancy, test_connector_updates, test_deploy on SQLite; test_hub_traffic, test_firewall_logs, test_syslog, test_connectors on PostgreSQL 16. Headless Chrome run with seeded data, screenshots reviewed, no page errors. ruff clean, node --check. Not run: Docker image smoke, Helm.
- Watch — `bytes` is the JSON size of the check-in, not wire bytes. `connector_hub.py` is unchanged; the count hooks into `syslog_intake.accept_from_site`, which the hub calls on every exchange.

## 2026-12-19 · Claude · Switches over SNMP, and choosing switches for a site-wide VLAN

- Branch `claude/switch-snmp-vlan-scope` · base `b592451` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. sam asked for SNMP polling of switches as an option alongside the APIs, and for include and exclude on the site-wide VLAN wizard.
- Feature — Any switch can be added over SNMP: Add device offers an SNMP entry under Cisco, Arista, Dell, HPE Aruba and Juniper next to the API one, and Other → Any switch for every other vendor. Stratum reads its name, model, serial, software version, ports with link state, speed, traffic and access VLAN, trunks, LLDP neighbors and learned MACs from standard MIBs, with SNMPv3 (authentication and AES privacy) or SNMPv2c. It only reads. See docs/snmp-switches.md.
- Feature — The site-wide VLAN wizard lets you choose the switches: all start included, clear any to leave them out (or Clear all, then tick the ones you want). Left-out switches get no lines, cannot own the gateway and are named in the review.
- How — drivers.py `SnmpSwitch(SnmpFirewall)` on the existing read-only `Query` (GET and GETBULK only): ENTITY-MIB chassis, IF-MIB ports (Ethernet and LAG types, rates from two reads 2 s apart), Q-BRIDGE PVID and static egress/untagged bitmaps (tagged anywhere = trunk) plus CISCO-VTP/VLAN-MEMBERSHIP for Catalyst, dot1qTpFdbPort (status learned, unicast only, VLAN via dot1qVlanFdbId), LLDP-MIB remote table with IPv4 management address. Missing tables read as None. `SnmpFirewall.NOUN` so the too-old-connector reason names the right device. Platform `snmp` (role switch, POLL and DISCOVERY only), routing skipped in `observe`, `config_save.MANUAL` and app.js save hint `write memory`. enroll.js: profiles may carry `platform` (driver key), `snmp()` replaces `firewall()` for SNMP fields. app.js `snmpPolled` for the Edit dialog. workflows.py `Intent.exclude` (vlan only, ids must be site switches, no duplicates, at least one left); workflows.js checkboxes, Include all / Clear all and a count, review note.
- API and data — `POST /change-plans` takes `exclude` (device ids) for `kind: "vlan"`; any other kind with a non-empty list is 422. `POST /devices` accepts `platform: "snmp"`.
- Migrations — **064** adds `snmp` to `device_platforms` (numbers assigned by the coordinator: 061–062 firewalls, 063 Meraki, 064 this, 065 clients/DHCP, 066 threat intel, 067 icons/traffic, 068 tenancy, 069 audit, 070–071 connector).
- Checks — Full SQLite suite (`--ignore=tests`): 901 passed, 3 failed: test_config_save::test_registry_matches_calls (fortigate has no save support entry) and test_log_destinations::test_event_ids (KeyError 'console') fail on the base too; test_connector_rotation::test_connector_rotates_through_tunnel failed once under load and passes alone. New test_snmp_switch (simulated SNMPv3 agent: Q-BRIDGE switch, IF-MIB-only switch, Catalyst trunks, release parsing, registry) and test_workflows::test_site_vlan_leaves_chosen_switches_out. test_registry fixed for the firewall role and SNMP switches without ACLs. ruff, `node --check` on changed scripts. Not run: PostgreSQL, browser tests, Docker smoke, Helm, a real switch.
- Next — Try a real switch over SNMPv3 (a Catalyst 9200 and an Aruba 2530 are good first cases) and check VLAN and trunk reads; CDP neighbors (CISCO-CDP-MIB) and Catalyst per-VLAN MAC tables (SNMPv3 context `vlan-N`) are not read yet.
- Watch — Firewall thread also edits `SnmpFirewall` and the routing-skip tuple in `observe`; expect a small merge there. The site-wide VLAN still includes SNMP switches by default; they get a plan with no lines.

## 2026-12-19 · Claude · Organizations with their own administrators

- Branch `claude/multi-tenancy` · base `b592451` (`claude/project-thread-1x687q`) · tip is the commit adding this entry. Sam asked to begin multi-tenancy: add new admins to new organizations. Organizations, per-organization access and delegation already existed; what was missing was provisioning an organization together with its administrators, and a check that every route keeps organizations apart.
- Feature — Add organization takes an optional first administrator (new account with a password, or an existing account), created in the same step. The Organizations list shows each organization's administrators and has **Add administrator** on every row for platform administrators, without switching organization.
- API and data — `POST /organizations` accepts `administrator: {username, password?}` (rolled back with the organization if it fails). New `POST /organizations/administrators` `{organization, username, password?}`, platform administrators only, reusing `tenancy.assign` in the target organization (audited there). `GET /organizations/overview` rows gain `administrators` (Full members; `null` where the caller lacks Full access).
- Migrations — none. 068 was reserved for this thread and is unused.
- Checks — New `test_tenant_isolation.py`: an administrator of a second organization calls every GET, POST, PUT and DELETE route with the first organization's site, device and member names; no response shows them, nothing of theirs changes, no 5xx. No leak was found, so no route changed. New `tests/tenancy.cjs` (Chrome, 1376 and 390 px). Full SQLite suite: 897 passed; 4 failures (`test_registry` x2, `test_config_save::test_registry_matches_calls`, `test_log_destinations::test_event_ids`, FortiGate registration) fail the same on the base without this change. ruff and `node --check app.js` clean. Not run: PostgreSQL (pgserver unavailable here; the new SQL is plain), Docker smoke, Helm.
- Next — Email invitations instead of a typed password, per-organization limits and branding, organization administrators managing their own API tokens.
- Watch — `/cves/refresh` can be started by any organization's administrator and refreshes shared threat intel; harmless, but decide whether it should be platform-only. New routes must keep `test_tenant_isolation.py` passing.

## 2026-12-19 · Claude · A firewall's logs and its polled address can differ

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Fix — Changing a firewall's management address no longer moves where Stratum expects its logs from. A FortiGate answers SNMP only on the interface the request arrives on, which is often not the address it sends syslog from; the Devices card still pairs the two.
- How — `POST /devices/{uid}/edit` renames the `firewalls` row (matched by old address or old name) and leaves its address; `firewallView` pairs a log registration with a device by address or by name within the site.
- Checks — pytest test_firewall_logs. Read-only SNMPv3 run against the lab FortiGate 60F (FortiOS 8.0.3) at its 10.42.10.1 interface: online, hostname, model, serial, version, uptime, CPU, memory, sessions, session rate, tunnels, HA and 26 interfaces with rates all read, and the result passes `remote_results.normalize`. Disk reads empty on this diskless model, as intended. The same unit gives no answer at 10.42.50.1.

## 2026-12-19 · Claude · Edit a device, and SNMP polling from every connector

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — Every device has an Edit button: change its name, management address, username or password (SNMP user, protocol and passwords for a firewall) without deleting and adding it again. Fields left empty keep what is stored, and Stratum polls again as soon as you save.
- Fix — Firewalls polled over SNMP failed with "Check credentials, platform and API support" on site connectors installed before SNMP polling existed. The SNMP reader now ships with the part of the connector that always updates itself.
- How — The read-only SNMP client (`Query`, `QueryError`, `REPORTS`) moved from snmp_trap.py into drivers.py: API 1 launchers (the lab's Windows connector reports `runtime_api` 1) take only the core modules from a release and keep the snmp_trap.py they were built with, which had no `Query`. The client borrows only the BER and USM helpers that file has had since before the base commit, through a lazy `_st` proxy; an AttributeError there reads as "connector too old". `POST /devices/{uid}/edit` (`DeviceEdit`: name, address, username, password, all optional): admin, not UniFi members, address checked by `enrollment_target`, stored username options kept unless the new value has its own, refused while a poll, console or reservation is active, `due=0`, the `firewalls` row follows a firewall, audit names the changed fields only. UI: `editDevice` in app.js, `#edit-device`.
- Checks — pytest test_snmp_query, test_firewall_logs (new `test_edit_a_device_in_place`), test_connectors, test_syslog, test_app. The client built and read back an authPriv message using the base commit's snmp_trap.py. Not run: a browser click-through of the Edit dialog on the live console (no sign-in), PostgreSQL.
- Watch — On 2026-12-19 the lab FortiGate at 10.42.50.1 answered neither ping nor SNMP from the connector PC (10.42.10.25), so after this fix the poll is expected to say "No SNMP answer" until SNMP is allowed on the firewall interface that traffic arrives on.

## 2026-12-19 · Claude · Real application logos

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — Applications and destinations in the Internet traffic panel show the product's real logo for about 200 products (OpenVPN, YouTube, Google, Claude, Plex, Discord, Cloudflare and more), bundled with Stratum. Products whose owners do not allow their logo in open logo sets (Microsoft, Amazon, OpenAI, Slack, Adobe and a few others) keep a coloured tile with initials.
- How — New generated `app_logos.js`: `appLogos` (name → brand colour and one 24 x 24 path) and `appLogoProducts` (132 further products with name words and host suffixes), built from the Simple Icons 16.41.0 npm package (CC0 1.0) by a one-off script that keeps only single-path icons whose path data is plain path syntax. app_icons.js draws the logo on the brand colour, matches names by whole words with the longest word winning (`Google.Drive` is Google Drive), and hosts by the longest suffix. Registered in api.py, index.html, Dockerfile, .dockerignore and test_app.
- Watch — The logos are trademarks of their owners, used only to identify a product. To add one, add its entry to both tables by hand or regenerate from the package; the generator is not in the repository.
- Checks — node --check; node run of `resolve` and `resolveHost` over sample FortiGate names; Edge run of the offline demo with a stubbed summary, screenshot reviewed, no page errors; pytest test_app.

## 2026-12-19 · Claude · Pictures in the wireless client panel

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — The wireless client panel follows the layout sam sent: a picture in the header, on each fact (hostname, IP address, MAC address, connected AP, SSID, current signal), on the Signal strength and Roaming history headings, and beside each access point in the signal readout and roaming list.
- How — ap.js `render` and the signal readout use `objectIcon`; index.html `#client-art` and heading icons; style.css sizes.
- Checks — node --check; Edge run of the offline demo (AP, then client), screenshot compared with the layout, no page errors; pytest test_app.

## 2026-12-19 · Claude · Application icons in the Internet traffic panel

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — The Internet traffic panel on Network-wide shows a picture beside every application, destination and talker. About 90 known products (Claude, ChatGPT, Plex, OpenVPN, ScreenConnect, Microsoft 365 and more) get a tile in their own colour; protocols such as HTTPS, QUIC and DNS and anything unknown get a picture for their category. The icons are built in, so nothing about your traffic is sent anywhere to look one up.
- How — New `app_icons.js` (`appIcons.app(name)`, `.host(name)`, `.device()`, `.resolve`): a product table (name, initials, colour, category, words in application names, host suffixes), protocol words, a well-known port table for names like `udp/7844`, and 24 category outlines. Tiles are initials on the product colour, not vendor logos. firewall.js `top` passes an icon function per list; `.app-icon` in style.css. Registered in api.py, index.html, Dockerfile, .dockerignore and the test_app asset list.
- Checks — node --check; a node run of `resolve` over sample FortiGate names and hosts; Edge run of the offline demo with a stubbed summary, screenshot reviewed, no page errors; pytest test_app.
- Next — Add products as they show up in real logs; use the same icons on the Firewall logs page.

## 2026-12-19 · Claude · Firewalls on Devices, polled over SNMP

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — Firewalls are devices now. Add device offers Firewall (Fortinet FortiGate, or any other firewall) and reads it over SNMP through the site connector: name, model, serial, software version, uptime, CPU, memory, disk, sessions, new sessions per second, VPN tunnels up, high-availability mode and every interface with its link state and traffic rate. SNMPv3 with authentication and AES privacy is the default; SNMPv2c is available. Stratum only reads.
- Feature — Devices shows a card for every firewall at the site with its status: online from SNMP, or receiving logs when it only sends syslog. A card opens the firewall, and a firewall that only sends logs offers Add SNMP polling with its name and address filled in. A firewall added on Devices is registered for its logs in the same step.
- How — snmp_trap.py gains `Query` (read-only manager: v2c and SNMPv3 authPriv, engine discovery, one clock retry, GET and GETBULK only, USM reports turned into plain reasons). drivers.py `SnmpFirewall` and `snmp_login` (username `user[;auth=sha256][;port=161]`, password = authentication and privacy passwords on two lines; username `v2c` = community in the password), imported lazily because API 1 connectors do not carry snmp_trap. Platforms `fortigate` and `firewall` (role `firewall`, POLL only); `remote_results.Switch.health`; routing and discovery extras skip firewalls; recommendations skip them. `POST /devices` inserts the `firewalls` row when none exists for the address. UI: enroll.js Firewall kind and SNMP fields, `firewallView.strip` and `firewallView.health`, `#firewall-strip` on Devices.
- Migrations — 060 adds `fortigate` and `firewall` to `device_platforms`. In use now: 001–060 (058 wireless_insights, 059 firewall_apps and firewall_names).
- Checks — pytest test_snmp_query (new: a simulated agent on localhost answers v3 authPriv with discovery, wrong authentication password, wrong privacy password, unknown user, GETBULK walks, v2c, a silent agent; the driver result passes `remote_results.normalize`), test_firewall_logs (new: enrolling a firewall registers it for logs). Edge run of the console with stubbed data: wizard v3 and v2c paths post the expected body, cards and device panel draw, no page errors. Not run: a real FortiGate (SNMP is not enabled on the lab unit yet), PostgreSQL, tests/browser.cjs.
- Watch — The FortiGate OIDs (fgSystemInfo 1.3.6.1.4.1.12356.101.4.1.x, serial 12356.100.1.1.1.0, HA 12356.101.13.1.1.0, tunnels 12356.101.12.1.1.0) were written from memory. A missing one reads as empty, not as an error, so confirm each value against a real unit. No Test connection step for firewalls yet: the first poll reports what is wrong.
- Next — Test connection for SNMP devices; per-tunnel VPN state; SNMP for other vendors' health MIBs (PAN-OS, pfSense).

## 2026-12-19 · Claude · Top talkers, destinations and applications on Network-wide

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — Network-wide shows an Internet traffic panel from the firewall logs: top talkers, top destinations and top applications over the last 24 hours, by volume. It appears once a firewall at the site has sent traffic logs.
- How — firewall_logs.py: `_traffic` takes `app`, `service`, `host`; FortiGate passes `app`, `service`, `hostname`/`dstinetsvc`, PAN-OS its application field. `ingest` folds allowed sessions into `firewall_apps` (per 10-minute bucket, `source` = `app` or `service`) and keeps the latest name per destination in `firewall_names`. `summary` adds `talkers`, `top_destinations` (by bytes, then connections), `applications`, `destination_names`. Migration 059. firewall.js `firewallView.top` draws `#traffic-top` on the dashboard.
- Limits — Application names need the firewall to log them (FortiGate: an Application Control profile on the policy, log all sessions). Without that the list shows the service matched by port, and says so. Only application counts from now on; earlier logs were folded without them.
- Checks — pytest test_firewall_logs (new FortiGate lines through connector intake to the summary), test_syslog, test_app, test_organizations. Edge run of the offline demo with a stubbed summary: panel draws, no page errors. Not run: PostgreSQL.

## 2026-12-19 · Claude · Wireless overview with pictures

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — The Wireless overview shows a picture on each summary card, trend card, section heading, access point and SSID row, following the layout sam sent.
- How — wireless_view.js `tile(..., picture)`, `heading`, `.wl-name` rows; three new `navigationIcons` (`wl-gauge`, `wl-fail`, `wl-trend`); `.wl-tile`, `.wl-art`, `.wl-h` in workflows.css.
- Checks — node --check; Edge run of the offline demo, no page errors, screenshot compared with the layout. Not run: tests/browser.cjs.

## 2026-12-19 · Claude · Delete an organization

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — Platform administrators can delete an organization from the Organizations page. The Delete button unlocks after a 10-second countdown, and Stratum refuses while the organization still has devices, connectors or offboarded archives.
- How — `tenancy.delete_organization` (`POST /organizations/delete`, body `{id, confirm: name}`): platform admin only, never `default` (it is the lock row and holds server settings), 409 with counts while devices, unrevoked connectors or archives remain; then deletes every row with that `tenant` in dependency order found by the SQLAlchemy inspector, and writes `delete organization` to the default organization's change log. app.js `deleteOrg` reuses the editor dialog with the countdown; deleting the current organization opens another.
- Checks — pytest test_organizations (new test: wrong confirm, default refused, connector blocks, viewer refused, rows gone, audit written): 9 passed on SQLite. Not run: PostgreSQL, a browser click-through of the dialog.

## 2026-12-19 · Claude · Wireless section in the sidebar

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — Wireless has its own sidebar section: Overview, Controllers, Access points, SSIDs, RF and channels, Nearby networks, and Events and sign-ins. For a Catalyst 9800 it shows access point health and uptime, clients per band and per SSID, a channel map from the radio scans, channel use, interference, noise and retries per radio, nearby and rogue networks (including ones that reuse your SSID names), why clients failed to sign in, and a week of wireless events.
- How — New `wireless_view.js` registers `operationsPages` `wl-overview`, `wl-rf`, `wl-air`, `wl-events`, all reading `GET /wireless/insight` (plus `wireless/ssids` for names and `syslog/messages?device=` for the controller log). index.html: new `data-more="wifi"` nav group; the old single Wireless entry under Network is gone and Controllers / Access points / SSIDs each highlight their own entry (the in-page tabs stay). Icons in `navigationIcons`; styles `.wl-*` in workflows.css; route in api.py; file in the Dockerfile and `.dockerignore` (a follow-up commit: the first image build failed without it and the upgrade rolled itself back). demo.js answers `wireless/insight` for simulated 9800s.
- Limits — RF insight is Catalyst 9800 only; UniFi and Aruba controllers say so. Failure reasons are the controller's totals since it started; only the overall sign-in failure count has a 24 hour figure. Controller log lines need the 9800's syslog pointed at the site connector.
- Checks — node --check; Edge run of the offline demo across all seven entries (titles, active entry, band switch, search keeps focus, event filter, no page errors); pytest test_app, test_wireless. Not run: tests/browser.cjs (its `nav [data-page=wireless]` clicks still resolve), PostgreSQL.
- Next — Delete organization with countdown; top talkers on Network-wide from firewall logs; firewalls on Devices.

## 2026-12-19 · Claude · Wireless clients on 17.15+ and RF insight collection

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Fix — Wireless clients of a Catalyst 9800 on IOS XE 17.15 or later show again on Clients and on each access point. Those releases name a client's AP by its Ethernet MAC, and Stratum only matched the radio MAC, so every AP showed no clients.
- How (fix) — drivers.py `Catalyst9800.access_points` keeps Ethernet MAC to radio MAC from `ap-join-info/ap-ethernet-mac`; `wireless.Reports(points, aliases)` uses it and falls back to the BSSID with its last four bits cleared.
- How (collection, no page yet) — `Catalyst9800.insight` reads, once per poll and inside the same deadline, capwap-data, radio-slot, radio-oper-stats, ethernet-if-stats, wlan-client-stats, rogue-data, rogue-stats and client-global-oper-data; radio-oper-data and rrm-measurement are shared with the AP reports through `taps`. `wireless.Insight` normalizes them (AP model, software, boot time, tags, uplink; per radio channel, width, power, utilization, interference, noise, DCA changes and a per-channel scan; the 400 strongest nearby networks; sign-in and roaming counters; client removal reasons listed in `wireless.FAILURES`). AP serial numbers are not kept. `wireless.roll` stores the report with a day of five-minute points and a week of events derived from the difference between polls (`wireless.changes`).
- API and data — Migration 058 `wireless_insights` (one encrypted record per controller). `GET /wireless/insight?site=`. `remote_results.Insight` validates `_rf` from connectors; the server must be upgraded before connectors send it (the dev deploy does this in order).
- Checks — pytest test_wireless (insight through poll and API, event derivation, Ethernet-MAC clients), test_wireless_matrix (five releases), test_connectors, test_offboard: 59 passed on SQLite. Read-only run against sam's 9800 (17.18): online in 2 s, 3 clients on their AP with IPs, 2 APs, 4 radios with scans, 182 nearby networks. Not run: PostgreSQL.
- Next — The Wireless pages that show this (in progress on this branch). Client names from the firewall DHCP log for wireless clients.

## 2026-12-19 · Claude · Say why RESTCONF returned no data

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Fix — A Catalyst 9800 or IOS XE switch that returns no RESTCONF data now says why: RESTCONF is not enabled (the web server answers HTTP 404), the account is refused (HTTP 403), or the login is wrong (HTTP 401), each with what to change.
- How — drivers.py `restconf_problem` makes one fixed read after an empty poll and maps its status code to `RESTCONF_OFF`, `RESTCONF_DENIED` or `RESTCONF_LOGIN`; nothing from the response is kept. `observe` uses it for `iosxe` and `c9800`.
- Cause of the report — sam's mtx-wlc-01 answers 404 from its web server for every /restconf path: RESTCONF is off on the controller. The old text suggested an account problem as well.
- API and data — None. The connector takes the change with its next signed update.
- Checks — pytest test_wireless (new parametrized case), test_device_pins, test_connectors: 23 passed on SQLite. A read-only probe of the controller from the connector's PC returned 404 for /restconf and 200 for /.
- Next — None.

## 2026-12-19 · Claude · One Add device wizard

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — Add switch is now Add device: choose Switch or Wireless controller, then the vendor, the platform, the connection and a review. Wireless controllers (Catalyst 9800, Aruba Mobility, UniFi) follow the same three steps as switches.
- Feature — Devices is the one place to add a device. The Wireless pages no longer have an add button; an empty Wireless page links to Devices.
- How — enroll.js: profiles carry `kind` (`controller`, `both` for UniFi), `fits` filters vendors and platforms, `#enroll-kinds` replaces the `#controller-type` select, and controllers get the Review step. app.js hides `#add` on wireless views. Test connection stays hidden for Catalyst 9800 and Aruba Mobility, as before. The offline demo offers switches only.
- API and data — None.
- Checks — Browser runs in Edge: a controller through all three steps posts `platform: c9800` and lands on Wireless; `#add` is hidden on Wireless; the offline demo still adds a simulated switch; no page errors. tests/browser.cjs updated for the new flow but not run here.
- Next — Screenshots in docs (add-switch.png, enroll-controller.png) show the old wizard.

## 2026-12-19 · Claude · Wizards apply through the console

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — Wizards now apply their change on Cisco switches ChangeGuard does not drive (for example a Catalyst 9200). The review has Apply to switch, which opens the remote console with the reviewed lines; after one confirmation Stratum runs them line by line, stops at the first line the switch refuses, saves the configuration and polls the switch.
- Feature — The VLAN, port profile, port description, discovery and LACP wizards give the exact lines on every Cisco IOS, IOS XE and NX-OS switch, not only the site-wide VLAN.
- How — workflows.py `CONSOLE_KINDS` and `CONSOLE_NOTE`: the plan carries `reference` lines when `lines` is empty. workflows.js `applies` and the `data-apply-plan` handler call `openConsole(d, lines, true)`. switch.js `applyAll` waits for a prompt after each line (20 s, 90 s for the save), matches refusals (`% Invalid`, `ERROR:`, `Command rejected` and similar), leaves configuration mode on a stop, and refuses to start at a `>` prompt. New `#terminal-run` button; it is hidden in the offline demo.
- Decision — No new server write path. The change runs in the administrator's own audited console session (Configure access), so monitoring-only defaults are unchanged and ChangeGuard stays the only timed-rollback path. The server does not record which lines ran; the console session is audited as before.
- API and data — None.
- Checks — pytest test_workflows, test_changeguard, test_remote_guard: 39 passed on SQLite. Browser run against a simulated switch (fake WebSocket): all lines applied and polled; refusal stops at the line and sends `end`; user-mode prompt refuses to start. Not run: a real switch (the next step is sam's C9200), tests/browser.cjs.
- Next — Try VLAN deploy on mtx-coreswitch-01 with sam; add `enable` handling if a login opens in user mode.

## 2026-12-19 · Claude · Add network in site and organization settings

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — Management networks in Edit site and Edit organization are a list with an Add network dropdown: type any address in the network, choose its size, see the range it covers, and add it. Overlaps with a network already in the list are refused before saving.
- Fix — Entering an address inside a network (10.42.10.10/24) no longer fails with "Invalid field: networks". It is saved as the network (10.42.10.0/24), and an entry that is wrong is named in the error.
- How — `tenancy.entered_networks` parses with `strict=False`, accepts commas or spaces and drops repeats; `Site.validate_networks` uses it. `api.invalid_text` returns a validator's own ValueError text (written in this repository) instead of only the field name. app.js `networkField` and friends keep a hidden `networks` input in step with the chips, including a valid network still in the open dropdown, so Save never loses it.
- API and data — 422 details for value errors now carry the validator's message. No migration.
- Checks — pytest test_connection (new case), test_organizations, test_app: passed on SQLite. Offline demo in Edge: add, host-bit normalisation, overlap refusal, remove, no page errors. Not run: tests/browser.cjs, PostgreSQL.
- Next — None.

## 2026-12-19 · Claude · A lost console session reconnects

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Fix — A remote console session that is cut off (a server or connector restart, a network drop) no longer freezes. The terminal says the connection was lost and opens the session again by itself, up to three times, keeping what was on screen.
- How — gateway.py `pump` sends `{"alive": true}` every 5 seconds and, when a session ends on purpose, `{"ended": "closed" | "idle" | "limit"}`. switch.js treats 20 seconds without a frame as a lost session, reconnects after 3, 10 and 20 seconds (also when the ticket request fails while the server is coming back), and does not reconnect a session the switch, the idle limit or the 30 minute limit closed. A click on Connect starts the count again.
- Cause of the report — the session sam had open at 14:38Z froze because a deploy restarted the API and the connector under it, and the browser was never told.
- API and data — Two new frames on the console WebSocket. No migration.
- Checks — pytest test_console_relay, test_console_setup, test_network: 20 passed on SQLite; `node --check switch.js`. Not run: the reconnect in a browser against a real restart, tests/browser.cjs.
- Next — Before a deploy, check `console_sessions` for an open session.

## 2026-12-19 · Claude · Console on older switches and prompt logins

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — The remote console opens on older Cisco IOS and Nexus software that offers only SHA-1 era SSH, and on switches whose login is a keyboard-interactive prompt (TACACS+ or RADIUS logins, Arista, Junos). The terminal says when a session runs on the older algorithms.
- How — `drivers.console_shell` is now the one way to open a console shell, used by gateway.py and by the connector. It tries `MODERN_SSH`, and on `KeyExchangeFailed` retries once with `LEGACY_SSH` added; `drivers.console_key` does the same for the host-key read (ciphers and MACs passed through `SSHClientConnectionOptions`). `preferred_auth` is `password,keyboard-interactive`. The hub passes `legacy` in the relay job; the connector answers `{"ready": true, "legacy": true}`; gateway.py emits event 1621 `console.legacy` and switch.js shows a note. gateway.py also reports a ValueError before a session opens instead of closing silently.
- Security — Polling is unchanged and still refuses SHA-1. The console fallback keeps the pinned host key. `STRATUM_CONSOLE_LEGACY=off` turns it off. Sam asked on 2026-12-19 for the console to work on every switch.
- API and data — Relay job field `legacy`, event 1621. No migration.
- Checks — pytest test_console_relay (new: an asyncssh server limited to group14-sha1, aes128-cbc, hmac-sha1 and ssh-rsa opens with the fallback and is refused without it; a keyboard-interactive-only server opens), test_console_setup, test_routing_ssh, test_events, test_connectors: 40 passed on SQLite. Not run: a real Nexus or IOS 15 switch (sam will provide a Nexus), tests/browser.cjs, PostgreSQL.
- Next — Try the console on sam's Nexus when it is enrolled.

## 2026-12-19 · Claude · Console from Windows connectors, client IPs from DHCP, VLAN dropdown, time zones

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Fix — The remote console and SSH polling work from a Windows site connector. Sessions were refused before they started ("The SSH session could not be opened") because Stratum asked for an SSH algorithm the connector's PC did not have.
- Feature — Clients and VLANs fill in IP addresses and names from the site firewall's DHCP log when the switch does not route and so has no ARP entry for its clients.
- Feature — On VLANs, a VLAN's clients unfold right under its row with an animated dropdown instead of a panel at the bottom of the page.
- Feature — The Schedule dialog lists every time zone, grouped by region with its current offset and a search box, and offers the NTP commands in the remote console when the device clock is off.
- How (console) — `drivers.ssh_algorithms()` now keeps only kex, cipher and MAC names that this asyncssh build has. asyncssh raises ValueError for a named algorithm it lacks: UMAC needs libnettle, which a developer PATH with Git has and the `NT AUTHORITY\LocalService` connector service does not. Event 1620 showed `kind=ValueError`; reproduced with PATH cut to System32. The host-key read passed because it names no MACs.
- How (IPs) — `GET /wired` fills a missing `ip` (with `ip_source: "dhcp"`) and `name` from `firewall_leases` for the same site and MAC, never over what the switch reported. The lab switch is layer 2: its RESTCONF ARP table holds the gateway and itself only.
- How (UI) — vlans.js keeps the dropdown row out of the cached table HTML (`drop()`), CSS animates grid rows 0fr to 1fr with staggered rows and honours reduced motion; 12 clients per page. schedules.js replaces the datalist (it showed only the prefilled match) with a search box and a grouped `<select>`, loads `/timezones` with the dialog, and `clock-fix` opens `openConsole(d, plan)` with `ntp server` lines for IOS and IOS XE. No new device write path: an administrator types each line.
- API and data — `/wired` entries may carry `ip_source`. No migration.
- Checks — pytest test_routing_ssh, test_console_relay, test_console_setup, test_connection, test_wired on SQLite: passed. Offline demo in Edge: VLAN dropdown open, switch, close with no page errors; time zone picker with a stubbed API (418 zones, search by city and offset). Not run: tests/browser.cjs, PostgreSQL, a real session through the installed connector (needs a signed-in administrator).
- Next — sam to retry Terminal on the dev server. Register the firewall under Security → Firewall logs to see client IPs. tests/browser.cjs cases for the dropdown and zone picker.

## 2026-12-19 · Claude · Console opens on its own

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only; on the dev server by git bundle.
- Feature — The remote console opens as soon as you open Terminal on a switch: no Read SSH key, no form and no Connect click. Stratum pins the SSH key the switch presents the first time (a later change is still refused) and uses the monitoring login. `STRATUM_CONSOLE_AUTO=off` keeps the confirmed setup.
- Fix — A console session from a Windows site connector no longer prepares Kerberos for the service account before the password login, and a session that cannot open is logged with its reason (event 1620 `console.refused`).
- How — `POST /devices/{uid}/console-setup/auto` (api.py) stores a `console_access` row with the key read now, no own secret and `configure`; it returns the existing access when one is set. `switch.js` calls it when no access exists, then starts the session itself. `drivers.ssh_connect` passes `gss_host=None`: the frozen Windows connector bundles pywin32, so asyncssh there built an SSPI client that the repo's own environment never does. `drivers.ssh_failure` maps any other asyncssh error to `shell`; the connector adds the exception class name (`kind`, an identifier only) to its error frame and gateway.py logs it.
- Security — Trust on first use replaces the fingerprint comparison by default. Sam asked for a console with no interaction on 2026-12-19. The pin, administrator-only access, audit entries and session limits are unchanged.
- API and data — New endpoint above, new event 1620. No migration.
- Checks — pytest test_console_setup, test_console_relay, test_events, test_connectors: 27 passed on SQLite. From the connector's PC the same SSH call opens a shell on the lab switch. Not confirmed: the exact exception the installed connector raised at 14:07Z (it reported the generic code); event 1620 will name it if it recurs. Not run: tests/browser.cjs, PostgreSQL.
- Next — Read event 1620 after the next console attempt on the dev server.

## 2026-12-19 · Claude · Connector setup wizard

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only (see the entries below); on the dev server by git bundle.
- Feature — Wizards → Connector setup walks through putting a connector at a site: choose the site, choose where it runs (Windows app, Linux or Raspberry Pi, Windows with Docker), get the installer and the one-time code or command, and watch it connect.
- How — `connectorWizard` in `workflows.js` (card appended to `#wizard-grid`, platform administrators only, simulated in the offline demo). It reuses `GET /connectors?site=`, `GET /connectors/downloads` and `POST /connectors`; the pairing code in step 3 is the only thing it creates, and it warns that the site moves to connector polling when it is not a remote site yet. Step 4 polls the site's connectors every 3 seconds until the new one is connected, offline or expired. Sites → Connectors is unchanged and still does everything else (failover, updates, rotation, uninstall).
- API and data — None. No migration.
- Checks — `node --check workflows.js`; all four steps walked in the offline demo in Edge with no page errors. Not run: tests/browser.cjs (no case added for the wizard yet), a real pairing through the wizard.
- Next — Add a tests/browser.cjs case. sam to try the wizard against the dev server.

## 2026-12-19 · Claude · Correct Windows connector download, ACL page tidy, missed release notes

- Branch `claude/project-thread-1x687q` · base `4cda310` · tip is the commit adding this entry. Local only (see the entry below). The release hook was not enabled in this clone, so the three commits before this one (`0498567`, `ccfa1f8`, `508e54e`) made no release. `core.hooksPath` is now `.githooks`, and the public lines below cover those commits too.
- Fix — Sites → Download connector now gives the current Windows installer (0.5.0, which pairs through Cloudflare Tunnel) and shows its version. It was still handing out 0.4.0.
- Fix — A switch with a long RSA SSH key (3072 or 4096 bits) behind a site connector is polled again. Before, the site appeared connected but its switches stopped updating.
- Fix — One poll result a site sends in an older format no longer stops everything else from that site, including the connector's own update.
- Fix — When a remote console session cannot open, the terminal says why: wrong SSH login, changed SSH key, switch unreachable or connector problem.
- Feature — Security is now five separate pages in the sidebar: Port security, ACLs, CVEs, Suspicious clients and Firewall logs. Each has its own title and icon, and the tab bar across the top is gone.
- Feature — The ACLs page opens the newest saved configuration by itself, and says where to capture one when a switch has none.
- Download — The repository's `Stratum-Site-Connector-x64.msi` was 0.4.0 (committed in `d557d13`) while `windows/installer.py` moved to 0.5.0 in `b416695`. Rebuilt on sam's PC with `python windows/build.py` (CPython 3.12.10, pinned `windows/requirements-build.txt`) and checked with `windows/verify_tray.py`. New `api.WINDOWS_CONNECTOR_VERSION`; `GET /connectors/downloads` gains `windows_version` (null when the file does not carry that version). `test_connector_downloads` now compares the API constant, `windows/installer.py` and the installer bytes instead of a fixed hash.
- API and data — `GET /connectors/downloads` +`windows_version`. No migration. On the dev server the 7 revoked `site_connectors` rows of the test site (and their 4 `connector_certificates`) were deleted by hand at sam's request; nothing purges revoked connectors automatically.
- Checks — test_connectors, test_app on SQLite (21 passed), `node --check`, ACLs and Firewall logs pages in the offline demo. Not run: `windows/verify_install.py` (it installs and removes the service, and this PC runs the live connector), PostgreSQL, Docker smoke, Helm.
- Next — Connector setup wizard under Wizards. Rebuild the MSI in Actions once minutes return and compare. Consider purging revoked connectors after a while.

## 2026-12-19 · Claude · Console failure reasons, and Security as five separate pages

- Branch `claude/project-thread-1x687q` · base `4cda310` (`codex/one-command` after PR #33) · tip is the commit adding this entry. **Local only**: sam asked on 2026-12-19 to stop pushing until GitHub Actions minutes reset. The dev server (10.10.10.254) gets these commits by git bundle and `./stratumctl upgrade --no-fetch`. Push the branch when sam says so; PR #34 holds the first two commits.
- Fix — Remote console. When a session did not open, the browser only ever said "Check your grant, the pinned host key and gateway connectivity", and it ignored the one `{"error"}` frame the server did send. Now `drivers.ssh_failure` maps the exception to a fixed code (`login`, `host_key`, `algorithms`, `unreachable`, `shell`, `failed`), a site connector sends `{"error": code}` before `{"closed"}`, `gateway.refuse` turns the code into fixed text (`drivers.SSH_FAILURES`), and `switch.js` shows it in the terminal and the note. Unknown codes and older connectors that only close get the `site` text. Direct (server-run) sessions report the same way. A missing grant or expired ticket stays silent as before.
- Fix — `test_connector_runs_ssh_with_the_pinned_key` wrapped `ssh_connect` again on its second run, so its "wrong pinned key" case dialled the first run's closed port and never tested a key mismatch. It now does, and also covers a refused login.
- Feature — Security is five separate pages reached from the sidebar (Port security, ACLs, CVEs, Suspicious clients, Firewall logs), each with its own title and the icon its sidebar entry has. The shared tab bar and the fixed "Security" title are gone. All five use one drawn icon style (`navigationIcons.security` and `.cves` are new; `security.png` and `cves.png` are still served but no longer used by the console). Firewall moved from Operations to Security and is labelled "Firewall logs".
- API and data — No API change. No migration. Connector frame `{"error": "<code>"}` on the console stream is new and optional in both directions.
- Checks — test_console_relay (new failure cases), test_console_setup, test_routing_ssh, test_connectors, test_app, test_events on SQLite. `node --check` on changed scripts. Security pages opened in the offline demo in Edge (no page errors). tests/browser.cjs updated for the new titles but not run in full. Not run: PostgreSQL, Docker smoke, Helm. test_console_grants fails on this Windows PC (`os.chown`) with and without this change.
- Next — A full console session against a real switch through the connector has to be run by sam (it needs an administrator sign-in). Connector setup wizard under Wizards. Download connector button and version check.

## 2026-12-19 · Claude · Accept RSA 3072 and 4096 SSH host keys from site connectors

- Branch `claude/project-thread-1x687q` · base `4cda310` (`codex/one-command` after PR #33) · tip is the commit adding this entry. Follows the entry below: with field names in the log, the dev server showed `Switch` / `ssh_key:string_too_long` for the IOS XE switch behind `mtx-dc01`.
- Fix — `remote_results.Identity.ssh_key` inherited the 512-character limit every report string has (`str_max_length`), but `drivers.SSH_KEY` allows 4096 base64 characters and an RSA 3072 key line is already ~550. Any remote switch with such a key, and no confirmed key yet, had every poll and every connection check rejected. The field now has its own limit (`SSH_KEY_MAX` 4200). Local (worker) polls were never affected, and the existing tests only used Ed25519 keys.
- API and data — No API change. No migration.
- Checks — test_routing_ssh (new RSA 2048/3072/4096 case through `normalize` for iosxe and nxos and through `Check`), test_connectors, test_connection on SQLite (25 passed). ruff check and format clean. Not run: PostgreSQL, Docker smoke, Helm.
- Watch — Other long strings from a site would hit the same 512 limit. None found in the Switch, Controller or UniFi models, but check when adding a field that can carry a key or certificate.

## 2026-12-19 · Claude · Keep a site connected when one poll result is out of date

- Branch `claude/project-thread-1x687q` · base `4cda310` (`codex/one-command` after PR #33) · fix in `0498567`, tip is the commit adding this entry. Found on sam's dev server: after the 13:07 UTC deploy, the Windows connector `mtx-dc01` was rejected every ~2 s (`connector.rejected`, `ValidationError`, 375 times in 6 h) and its IOS XE switch stopped updating. One invalid poll result rejected the whole exchange, which also rolled back the connector update offer that would have fixed it, so the site could never recover on its own.
- Fix — A remote poll result that fails `remote_results.normalize` validation is dropped (nothing stored) and the exchange continues, so jobs and updates still reach the site. New event 1619 `connector.result.rejected` (device, platform, `model`, `where`). `connector.rejected` gains `model` and `where` for validation errors. `where` lists field paths and pydantic error types only, never input values.
- API and data — No API change. No migration. Events catalog +1619 (docs/logging.md).
- Checks — test_connectors, test_events, test_connector_updates, test_redundancy, test_tunnel on SQLite (47 passed). `test_connector_rotation::test_site_identity_store_confirm_and_revert` fails on this Windows PC with and without this change. ruff clean. Not run: PostgreSQL, Docker smoke, Helm.
- Next — Read `where` on the dev server to see which field the old connector sends, then decide whether the model should accept it.

## 2026-12-19 · Claude · Organization and site switcher back at the top of the sidebar

- Branch `claude/site-switcher-top-bar` from `codex/one-command` `4cda310` · tip is the commit adding this entry.
- Feature — The organization and site switcher sits at the top of the sidebar again, under the Stratum logo, as in Meraki. It is an accent card with ORGANIZATION and SITE labels so the current scope stands out. The desktop header now holds only the menu button, search and the page tools.
- API and data — None. app.js `layoutNavigation()` always places `#scope-bar` after `#sidebar .brand` (it used to move into the header when the sidebar was expanded). Styles are in appearance.css after the illustrated-selector rules. The `header #scope-bar` rules stay for anyone who moves it back.
- Migrations — None.
- Checks — `node tests/browser.cjs` in Chrome passed (two assertions updated: the switcher is checked under the logo, and the menu-art count excludes the switcher's own Organizations and Sites art). Visual check of the demo at 1440 px expanded and compact, the open site picker, and 390 px mobile. Python tests not run (no Python change).
- Watch — In the compact rail the header still shows the organization select, as before.
- Follow-up — The Organizations and Sites menu items are removed (sam: redundant with the switcher). Their pages open from the switcher's directory link: All organizations (organization tab) and Organization overview (site tab), still gated by `accessible()`. The matching switcher button is marked `.active` on those pages. `#org-count` and `#site-count` are gone. tests/browser.cjs opens both pages through the switcher (`openDirectory()`), menu-art count 22 → 20; passed in Chrome.

## 2026-12-19 · Codex + Claude · Shared local AI server with per-site opt-in

- Branch `codex/local-ai` · Codex's draft `17a0b48` applied unchanged on `aa2cbc8` (the snapshot it was built against), migration renumbered in `884e89f`, then merged with `codex/one-command` `1a1e346` (after PR #32) · tip is the commit adding this entry. Codex built it as a loose patch outside git; Claude committed, integrated and reviewed it.
- Feature — A platform administrator connects one private Ollama, OpenAI-compatible or Open WebUI server under Settings → Local AI, discovers and tests models, and can pause or disconnect it. Site administrators opt each site in and choose a site review, incident brief or port-capacity report, with an input preview. See docs/local-ai.md.
- Fix — Changing a per-organization AI server address or provider no longer carries the old destination's saved key and CA certificate over to the new one.
- API and data — Platform-admin `GET /settings/local-ai`, `POST /settings/local-ai/{discover,test,save,pause,remove}`. `/recommendations/ai/sites` takes `revision`; `/recommendations/ai/preview` and `/recommendations/ai/reviews` take `task` (`review`, `incident`, `capacity`). The first central save, and any provider or URL change, turns off every site's AI, schedules and backup sharing. No fallback to legacy per-organization connections once a central server exists.
- Merge with suspicious clients — `ai_reports` now has both `kind` (`site`/`clients`, from 056) and `task` (from 057). Suspicious-client reviews run through the central server when one is set, always with `task='review'`, and `GET /suspicious/ai` reports the central server as connected.
- Review changes — Loopback (127/8, ::1) is now accepted as an AI server address, because Ollama listens only on 127.0.0.1 by default and Stratum also runs as a Windows service. Link-local, CGNAT and public addresses are still refused. Added docs/local-ai.md.
- Migrations — **057** `lan_ai` table, `ai_reports.task`, `ai_reports.lan_revision` (Codex's draft called it 045, which console access already uses). Next free 058.
- Checks — Full SQLite suite (see the commit for the count), 55 AI-related tests on temporary PostgreSQL (test_lan_ai, test_lan_provider, test_recommendations, test_suspicious), `node tests/local_ai.cjs` in Edge, `node --check` on every script, ruff on changed files. Not run: Docker image smoke tests, compose config, Helm lint, HA labs, a real model server.
- Next — Pilot with a real Ollama on the LAN: verify network policy and CA trust from both API and worker, and check model context size and timeouts on a large site.
- Watch — The 4-call concurrency limit is per process. Reports fail if the server revision changes while they wait, by design. Rolling the application back below this version would bring legacy per-organization connections back into use.

## 2026-12-19 · Claude · Connector overhaul: certificate rotation, Stratum-named releases, tunnel hardening, firewall syslog

- Branch `claude/connector-overhaul` · base `8a05536` (`codex/one-command` after PR #31) · tip is the commit adding this entry. Sam asked for a rebuild of the site connector that follows every Stratum update with a matching version and no reboot, is solid through Cloudflare Tunnel, rotates certificates regularly between hub and connector (the hub certificate ran to 2029), and collects firewall syslog (traffic, DHCP, DNS) for the dashboard. Also removes the Windows app's routing checkbox.
- Rotation — `connectors.py` (`rotation_due`, `renew`, `promote`, `request_rotation`, `rotation_state`), `connector_hub.rotate`, `connector.Rotation`, identity store in `connector_link.py` (`active_identity`, `store_identity`, `confirm_identity`, `revert_identity`, `forget_identity`). Two steps: the hub asks (`jobs.rotate`), the site sends a CSR for a new P-256 key in the next exchange (`renew`), the hub signs (subject/EKU/lifetime from the hub) into `next_certificate`, the site stores it under `<state>/identity/<fp16>/` with a `current.json` pointer (origin = install cert fingerprint, so re-pairing wins) and reconnects; the first session with the new fingerprint promotes it (`converse` → `promote`), retiring the old one into `connector_certificates` (download-only via `known()`, capped at `client_days`). Unconfirmed identity refused (close 1008 / PermissionError) → `revert_identity`. `CONNECTOR_ROTATE_DAYS` 7, `CONNECTOR_CERT_DAYS` 45. Only hubs with the built-in CA rotate. `connector_enroll.fetch` uses the rotated identity when `CONNECTOR_STATE` is set; install-site.sh/.ps1 mount `stratum-site_updates:/state:ro` for it.
- Hub certificate — `connector_pki.HUB_DAYS` 90, renewed with 45 days left; legacy 825-day certs replaced at next start. Direct hub hot-reloads hourly (`renewal`, `reload_certificate`); tunnel picks it up per connection. EKU checked both ways (`_usage`), CA bundle accepted. Sessions capped at 12 h (`SESSION_SECONDS`), tunnel handshakes limited to 64 (`CONNECTOR_HANDSHAKES`, close 1013).
- Releases — launcher API 2 (`connector_runtime.API = 2`, `EXTRA` = site_receiver, snmp_trap, site_guard, guard_device, wizard_commands; `RESERVED` and stdlib names refused). Hub builds API 1 (six modules, for existing launchers incl. MSI 0.5.0) and API 2 releases; `connector_release.label()` names them by the Stratum version (`releases.js` / `STRATUM_VERSION`); `connector_releases` keeps old names (`connector_updates.remember`, called at hub/API start). Status `version` is the label, `code` the hash.
- Tunnel — `SecureChannel` splits >512 KiB messages into MORE/LAST records when both sides send `"frag": 1` (old peers unchanged). Cloudflare refusals classified in `connector.refusal` (event `connector.link.blocked`). WebSocket pings every 20 s. `CONNECTOR_PROXY` (HTTP CONNECT). Software cache moved to the writable state folder (it was in the read-only install folder on Docker/Windows).
- Site settings — hub pushes `config` {networks, firewalls, digest} when the connector's reported digest differs; `connector.apply_config` validates (prefix ≥ 8, /32 firewalls, ≤ 64) and persists `site-config.json` in state.
- Firewall — `firewall_logs.py` (parsers, registry, intake split in `syslog_intake.accept_from_site`, 10-minute aggregation, summary), `firewall.js` (Monitor → Firewall), connector firewall allowance 2000/s burst 20000, batch 2000. Batch limit at the hub raised to 2500 records.
- API and data — `POST /connectors/{uid}/rotate`; `GET/POST /firewalls`, `POST /firewalls/{uid}/remove`, `GET /firewalls/summary?site=&hours=&firewall=`, `GET /firewalls/leases`; connector status entries gain `rotation`, `code`, `launcher`. Events 1613–1618.
- Feature — Site connectors now swap their key and certificate every 7 days on their own, so a copied key stops working within days. Nothing to re-pair and no restart.
- Feature — Each Stratum update ships a matching connector version, named after the Stratum release, that connectors install by themselves without a reboot.
- Feature — Monitor › Firewall shows traffic, blocked connections, DNS lookups, DHCP leases and VPN and threat events from your firewall's syslog (pfSense, OPNsense, UniFi, FortiGate, Palo Alto, Cisco ASA, SonicWall, Sophos, Meraki, MikroTik, Linux).
- Fix — Connectors through Cloudflare Tunnel handle large messages, explain Cloudflare refusals and keep the hub certificate renewed without a restart.
- Fix — The Windows app no longer shows the unused routing checkbox; routing follows the server.
- Migrations — 054 (rotation columns on `site_connectors`, `connector_certificates`, `connector_releases`), 055 (`firewalls`, `firewall_flows`, `firewall_dns`, `firewall_leases`, `firewall_events`). 052 CVE, 053 read-only API and 056 suspicious clients are on other branches. Next free 057.
- Checks — see the PR; new `test_connector_rotation.py` (13) and `test_firewall_logs.py` (25); full root pytest on SQLite. Ruff check/format on changed Python, `node --check` on changed JS. Not run: PostgreSQL, live Cloudflare, a real Windows host or firewall.
- Next — Rebuild the MSI (workflow_dispatch on windows-connector.yml) and replace `Stratum-Site-Connector-x64.msi` so Windows gets launcher API 2 and loses the routing box; existing MSI 0.5.0 still rotates through API 1 updates. Docker sites get API 2 on the next `sudo sh /opt/stratum-site/install.sh`. Consider CA rollover before 2036.
- Watch — Rotated keys live in the launcher state folder: `docker compose down -v` at a site deletes them and the connector falls back to its pairing certificate, which stops working once retired (re-pair). Touches `connector.py`, `connector_link.py`, `connector_hub.py`, `connector_runtime.py`, which ship to connectors through signed releases.

## 2026-12-19 · Claude · Suspicious clients under Security

- Branch `claude/suspicious-clients` · base `69183b8` (`codex/one-command` after PR #30) · tip is the commit adding this entry. Sam asked for a spot in the Security tab for clients that may be acting suspicious (ports unplugged and replugged a lot, lots of MACs on a port, anything else), using the local AI API.
- suspicious.py (new, in the Dockerfile) — rules over existing data only, no device reads: `issue_changes` (replugs, after-hours link-ups with `sites.timezone`), `devices.latest` ports (`mac_count`, `security_locked`), decrypted `wired_reports` (one MAC on two access ports, one IP with several MACs minus HSRP/VRRP/GLBP virtual MACs, many IPs per MAC, locally administered MACs, clients on each flagged port), issues `mac_flap` and `err_disabled` with a security reason, syslog kinds `client_security` and `duplicate_address`. Access ports only (`access_ports()`: not trunk/uplink/port channel, neighbor not a switch/router/AP; a phone port stays an access port). Two signals on one port lift low to medium. Thresholds via `STRATUM_SUSPECT_*`.
- syslog_intake.py — new classify kind **`client_security`** (PSECURE_VIOLATION, DHCP_SNOOPING, SW_DAI, IPSG, STORM_CONTROL, DOT1X/MAB/AUTHMGR failures) placed after err_disabled and before neighbor/auth_failure, with subject = interface; added to NOTABLE and HINTS; syslog.js label. Err-disable messages still classify as `err_disabled`.
- ai_review.py — `ai_reports.kind` (`site` default, `clients`). `start(..., kind)`, `reports(..., kind)`, `preview(..., kind)`; `execute()` picks `suspicious.payload` and `suspicious.SYSTEM_PROMPT` for `clients`; pruning and the running check are per kind. The site review payload gains `suspicious_clients` (top 25). `recommendationsView.prose` is exported for reuse.
- Console — suspicious.js (`operationsPages.suspicious`): tiles, filters, findings with evidence and clients on the port, Open port, Mark as expected / Watch again, AI review card. Nav button in the Security group with `#suspect-count` (high count) and an SVG `suspicious` icon; fourth tab in the Security tab bar in workflows.js and cves.js. Offline demo data in demo.js. Mobile Security tab bar scrolls instead of wrapping.
- Feature — Security → Suspicious clients flags access ports and wired clients that behave oddly: repeated unplugging, many MAC addresses on one port, one MAC on two ports, one IP answered by two MACs, MAC flapping, and port security, DHCP snooping, ARP inspection or 802.1X violations.
- Feature — Administrators can ask the organization's own AI server to review a site's suspicious clients, and mark findings as expected.
- tests/browser.cjs — on top of PR #30 (routing message, hub ready): the sidebar icon check accepts `.cves-bug` and compares unique sprite positions to the icon count (it expected 23 of 22), and a new Suspicious clients step. With these and the enroll.js fix the suite passes end to end.
- Fix — The offline demo's Add switch › Test connection works again (enroll.js no longer reads a username field the demo hides).
- API and data — `GET /suspicious?site=` (client access; MACs shortened and IPs hidden for non-admins), `POST /suspicious/expected {finding, note}`, `POST /suspicious/expected/reset {finding}`, `GET /suspicious/ai?site=`, `POST /suspicious/ai {site}` (202), `GET /suspicious/ai/preview?site=` (administrators). Asset `/suspicious.js`.
- Migrations — 056: `ai_reports.kind`, `suspicious_expected(tenant, finding, rule, device, note, actor, stamp)`. 054 and 055 are claimed by the connector overhaul, 053 by the Colony API. Next free 057.
- Checks — test_suspicious.py (8: replugs vs uplinks, MAC table signals and masking, phone allowance and trunks, issues and syslog incl. classify, after hours with a time zone, expected/reset/permissions, AI review kind with MockTransport, helpers); related suites (test_recommendations, test_syslog, test_app, test_issues, test_deploy) 152 passed; full pytest on SQLite 794 passed / 18 skipped; Ruff clean on changed files; `node tests/browser.cjs` passes end to end (Chrome) with a new Suspicious clients check; offline demo at 1440 px and 390 px (screenshots in docs/). Not run: PostgreSQL (no pgserver for Python 3.13 here), real switches, a real AI server.
- Next — When the connector overhaul's firewall syslog (DHCP, DNS, traffic) lands, add rogue DHCP server by address and unusual DNS as signals in `suspicious.gather`. Wireless (rogue AP, deauth) needs controller data first.
- Watch — `syslog_intake.RULES` order matters: `client_security` sits before `auth_failure`, so 802.1X failures no longer count as device sign-in failures. Findings are computed on each request (decrypts the site's MAC tables); if sites grow past a few thousand access ports, cache per poll.

## 2026-12-19 · Claude · Browser suite: routing message and connector step

- Branch `claude/routing-browser-test` · base `1abc2b1` (`codex/one-command` after PR #29) · tip is the commit adding this entry. The NOC thread found `tests/browser.cjs` failing at the device-page Routing check.
- Cause — PR 17 turned routing on by default, so a supported switch with no snapshot now says "No routing snapshot yet" instead of "No current routing snapshot…enable routing collection". Test-only: the console behaves as intended.
- tests/browser.cjs — expects the new text. The test server now sets `CONNECTOR_HOST` and a fresh `hub_status` heartbeat, so Sites → Connectors reads the hub as "manual" and shows the pairing form; the suite had stopped there since the connector readiness steps landed.
- API and data — None. Migrations — None.
- Checks — `node tests/browser.cjs` (Chrome) now passes both steps and runs to the sidebar icon check on Organizations. With that check skipped locally, it also passes every Routing step (snapshot, BGP plan, troubleshoot, changes, neighbors, mobile) and stops later in the offline demo's Add switch (`Simulated identity`, line ~1480).
- Next — Sidebar icon check (`#sidebar nav button` all with icons, 22 illustrated icons, 23 positions) fails after the recent nav additions (Clients, VLANs, NOC); whoever owns the nav should update the icons or the counts. Then the demo Add switch step.
- Watch — Only `tests/browser.cjs` changed.

## 2026-12-19 · Claude · NOC dashboard: top clients and fleet panels

- Branch `claude/noc-dashboard` · base `69183b8` (`codex/one-command` after PR #30) · tip is the commit adding this entry. Sam asked for top clients by bandwidth on the NOC dashboard, plus anything else useful for NOC technicians because the page looked bare.
- Console only (monitor.js, style.css, demo.js, tests/browser.cjs). The switch throughput board is unchanged and stays on top; new panels render around it:
  - Status summary — devices up / total (partial, not answering, restarted in 24 h from `uptime_seconds`), active issues (critical/warning), client traffic for the window, busiest client now, known-exploited CVEs, next restart or software update.
  - Top clients — `GET /talkers` (talkers.py). "Right now" ranks the past hour's top 25 by `rx_bps+tx_bps` at the last poll; "1 hour" and "24 hours" rank by bytes. Top 10, click opens the device and port.
  - Active issues (`GET /issues?hours=24`, open only, critical first, 8 max), Devices needing attention (stale/poll error, partial, restarted in 24 h; from inventory), Upcoming maintenance (`GET /restarts` + `GET /software/jobs`, open states), Vulnerability exposure (`GET /cves`: KEV, P1, past deadline, affected switches, worst 3).
  - Customize has a Panels group; hidden panels are saved as `hide: [...]` in the existing `noc.<scope>` preference and their APIs are not called. Refresh: issues and talkers every sync (15 s), schedules every 60 s, CVEs every 5 min; a failed source shows its error in its own panel only.
  - Wall display keeps summary on top, throughput + busiest ports side by side, and the new panels below (the wall scrolls when every panel is on).
- demo.js — simulated `cves`, `restarts` and `software/jobs` responses for the NOC dashboard only (the CVEs and Scheduled tasks pages still say they need the server and never read them).
- Feature — The NOC dashboard shows the clients using the most bandwidth right now or over the past hour or day, along with a status summary, active issues, devices that need attention, upcoming restarts and updates, and CVE exposure. Each panel can be hidden in Customize.
- API and data — None. Migrations — None.
- Checks — node --check monitor.js demo.js tests/browser.cjs; pytest test_deploy.py test_app.py (63 passed, 2 skipped); headless Chrome on the offline demo at 1440×900, 1920×1080 wall and 390 px: panels render, window switch, client row opens the device, hiding a panel, no horizontal overflow, no page errors. `node tests/browser.cjs` stops earlier at the routing step (`No current routing snapshot`, line 386) on this base without these changes too, so the new NOC assertions in it were not reached; the same assertions were run in a standalone demo script. Not run: live server, PostgreSQL.
- Next — Colony API / suspicious clients: a "Suspicious clients" panel fits next to Top clients (add a key to `panelNames` and a source in `loadExtras`). Firewall syslog could feed a "Top blocked" panel the same way.
- Watch — Fix the routing step in tests/browser.cjs (pre-existing). Top clients "Right now" only sees clients in the past hour's top 25 by volume.

## 2026-12-19 · Claude · Read-only API v1 for Colony: tokens, summary, status webhooks

- Branch `claude/read-api` · base `c2c7307` (`codex/one-command` after PR #27, CVEs; includes PR #25 device uptime) · tip is the commit adding this entry. Sam asked for a way for Colony to read Stratum without a stored password, session expiry or the shared sign-in limit.
- read_api.py (new, in the Dockerfile) — tokens (`stm_` + 32 random bytes, SHA-256 `hash` stored, last 4 chars as `hint`, scope `tenant` + optional `site`, `expires`, `used` written at most once a minute, `revoked`); `describe_device()` is the one definition of a summary row (status, `stale` = due + 60 < now as in app.js `status()`, `last_ok`, uptime, port counts up/down/disabled, AP and client counts for controllers); response models for the schema; status webhooks (`evaluate()` claims each webhook every 15 s like alert_rules, keeps a device→state snapshot, queues `device.status_changed` on online/error/stale changes; `dispatch()` posts with `X-Stratum-Signature: sha256=HMAC(secret, "<timestamp>.<body>")`, retries 1/2/4/8/16 min). `poll.main` runs `read_api.worker()` beside `alerts.worker()`.
- api.py — `APIRouter` `/api/v1` with `reader`: `Authorization: Bearer` → `read_api.authenticate`, otherwise the console session (`active(who())`). Routes `GET /api/v1/summary[?site=]`, `/sites`, `/devices/{id}`, `/token`, `/openapi.json` (v1 routes only, HTTPBearer scheme). Only GET exists there, and `protect` refuses other methods without `X-Stratum`, so tokens cannot write. Bad tokens: 401, `auth.token.rejected`, then 429 through `security.throttle`. Platform-admin routes `GET /settings/api-access`, `POST /settings/api-tokens`, `/settings/api-tokens/{id}/revoke`, `/settings/api-webhooks`, `/settings/api-webhooks/{id}/test`, `/settings/api-webhooks/{id}/delete`; all audited.
- poll.record — stores `last_ok` in `devices.latest` (set on online/partial, carried over on error; old snapshots fall back to `stamp`). `uptime_seconds` comes from PR #25; booted_at is derived, not stored.
- security.access_required — `/api/v1/` requests with a bearer token skip the Cloudflare Access check.
- Console — Settings › **API access** tab (settings.js, style.css): token list with scope, creator, expiry, last used, Revoke; create form with org/site/expiry; one-time token or signing secret panel with Copy; webhook list with last delivery or problem, Send test, Remove. Redraws only on data changes so a half-typed form survives the 15 s refresh.
- Feature — Other applications can read Stratum with read-only API tokens from Settings › API access, including a per-device summary with uptime and stale status, and can receive signed webhooks when a device fails, recovers or goes stale.
- API and data — See above. Contract: docs/api-v1.openapi.json (test_schema_contract fails if the v1 schema changes; regenerate only for additive changes). Docs: docs/read-api.md (includes the LAN reverse-proxy setup with Caddy and nginx).
- Migrations — **053** `api_tokens`, `api_webhooks`, `api_webhook_events` (FKs cascade on organization and site delete/rename). Numbering from the coordinator: 050 scheduled reboot, 051 unused (uptime needed none), 052 CVE work. 054–055 are reserved for the connector overhaul and 056 and up for suspicious clients.
- Events — 1209 `auth.token.rejected`, 1503 `alert.webhook.delivered`, 1504 `alert.webhook.failed`, 1505 `alert.webhook.unavailable` (docs/logging.md).
- Checks — test_read_api.py (8: tokens shown once/hashed/revoked/expired, read-only refusal of writes and console routes, validation, summary incl. stale/last_ok/uptime/ports/site scope, controller counts, schema contract, Access exemption, webhooks with signature, retries and test event) on SQLite and PostgreSQL 16; full pytest on SQLite after rebase (see the PR); Ruff clean on new files; headless Chrome: Settings › API access create token, one-time panel, webhook add, form kept across a refresh, then `/api/v1/summary` with the token. Not run: Colony itself, a real reverse proxy.
- Next — Colony: create a site or org token, poll `/api/v1/summary`, add a webhook to Colony's incoming URL. Possible follow-ups: org administrators managing their own tokens (today platform administrators only); a `since=` filter if Colony wants deltas.
- Watch — `/api/v1` is a promise: add fields, never rename or remove without `/api/v2`. Changing `describe_device` changes both the summary and webhook bodies.

## 2026-12-19 · Claude · CVEs under Security, with patching plans

- Branch `claude/cve-exposure` · base `24218f8` (`codex/one-command` after PR #26) · tip is the commit adding this entry. Sam asked for a CVEs tab that scans every switch release against global threat intelligence and gives next steps and patching plans with remediation steps, under Security with Sam's bug icon (`cves.png`).
- threat_intel.py (new, in the Dockerfile) — `cpe_names(platform, release)` maps releases to NVD CPE names (IOS XE zero padding removed, Junos update field, Aruba family prefix stripped; SONiC/UniFi and bare trains are "not matched"). `refresh()` queries NVD CVE API 2.0 per CPE (`cpeName` + `isVulnerable` + `noRejected`, paged, 6.5 s apart or 0.7 s with a key), then CISA KEV and FIRST EPSS for matched CVEs only; `compact()` keeps a few fields, never raw responses. `report(user, site)` builds findings (P1–P4 with deadlines from first-seen date), per-device state, plans per (platform, release) with target scan, lifecycle (lifecycle.py), mitigations by advisory keyword, pilot and waves, and next steps.
- Worker — `threat_intel.worker()` added to `poll.main()`; `claim()` is a compare-and-set on the `_state` row so one worker refreshes. Daily by default; `STRATUM_THREAT_INTEL=0` turns all outbound calls off. Only vendor, product and release are sent.
- Console — cves.js (`operationsPages.cves`), nav button in the Security group with `#cve-count` (known-exploited count), a CVEs tab on the Port security / ACLs tab bar, title icon via appearance.css. Plan upgrade calls `startWorkflow('firmware', …)` with the target version.
- Feature — Security → CVEs matches switch releases against NVD, CISA known-exploited vulnerabilities and EPSS, and gives next steps and a patching plan with remediation steps for each release.
- API and data — `GET /cves?site=` (any scoped user), `POST /cves/refresh` (administrators), `POST /cves/settings {auto, nvd_key?}` (platform administrators; key Fernet-encrypted, `""` removes it). Assets `/cves.js`, `/cves.png`. Env `STRATUM_THREAT_INTEL`, `STRATUM_THREAT_INTEL_HOURS`, `STRATUM_NVD_API_KEY`, `STRATUM_NVD_URL`, `STRATUM_KEV_URL`, `STRATUM_EPSS_URL` (compose api/worker/node pass the first and third).
- Migrations — 052 `threat_intel(name, body, fetched)` (coordinator assigned 050 reboot, 051 uptime, 053 Colony API). Next free 054.
- Checks — test_threat_intel.py (CPE mapping incl. injection, priorities, MockTransport NVD paging/KEV/EPSS, nothing private sent, plans and target scan, permissions, NVD 500 and EPSS 500 errors without leaking the key, saved key encrypted, kill switch); full pytest on SQLite 749 passed / 18 skipped; Ruff clean on changed files; headless Chrome on simulated devices and simulated feeds: plans, vulnerabilities filter, switches, tab bar, 390 px. Not run: live NVD/CISA/FIRST, PostgreSQL.
- Next — Codex: Helm values for the three env vars; an optional Cisco openVuln API source (needs client credentials) would give exact first-fixed releases for Cisco. The scheduled firmware/reboot thread can take a plan's waves (`plans[].pilot`, `plans[].waves`) as its schedule input.
- Watch — NVD sometimes lags vendor advisories; the page says so. Cisco records often enumerate versions, so "Fixed in (NVD)" can be empty and the plan links the Software Checker.

## 2026-12-19 · Claude · Scheduled restarts and Catalyst software updates

- Branch `claude/scheduled-reboot` · base `f9298ba` (`codex/one-command` after PR #25) · tip is the commit adding this entry. Sam asked for "schedule reboot" on a device at the site's local time, refused when NTP or the device clock is wrong, then a scheduled firmware update for Cisco IOS switches in the same place, with the image pushed to the switch ahead of time because access can drop during the upgrade. Sam's switch is a C9200 on IOS XE 26.2 behind the Windows connector.
- Modules — `reboots.py` (site time zones, clock checks, restart schedules) and `software_updates.py` (image library, chunked uploads, update jobs, central worker, connector hand-off), both in the Dockerfile COPY list. Device calls live in `drivers.py` (already in `connector_runtime.MODULES`): `read_clock`, `restart`, `xe_stage`, `xe_activate`, `xe_commit`, `firmware_step`. UI in `schedules.js` (device dialog, Operations › Scheduled tasks); `settings.js` Device writes now has three switches.
- Time — `sites.timezone` (IANA, `tzdata==2026.6` pinned). Wall time to UTC refuses DST gaps and repeats. Clock check: IOS XE RESTCONF `device-system-data/current-time` plus `Cisco-IOS-XE-ntp-oper` (sys-peer); NX-OS/EOS CLI; others the HTTP `Date` header. The job carries the server time and the poller stamps `received`, so a skewed connector host is corrected out. Limit 120 s; NTP configured but unsynced refuses; no NTP with a good clock is allowed. Checked when scheduling (fresh within 10 min) and again in the same session right before the restart or activation.
- Restarts — IOS XE `Cisco-IOS-XE-rpc:reload`, NX-OS `terminal dont-ask ; reload`, EOS `reload now`, AOS-CX `POST /boot?image=<running>`, Junos `request-reboot`; optional save first (reuses the save calls). A dropped connection after sending counts as sent. States scheduled → sending → sent → down → done (or failed, missed after 15 min late, not_back after 45 min, cancelled). Rides on the poll (`claim`/`record` like config saves); the hub and connector lease is 150 s (`LONG_POLL`) when a clock check or restart rides on it. Uses `uptime_seconds` from PR #25 to confirm the restart, or to mark it failed when uptime shows no reboot 10 min after sending.
- Software updates — Catalyst 9000 only (`cat9k_lite_iosxe` → C9200, `cat9k_iosxe` → C9300/9350/9400/9500/9600, `cat9k_iosxeldpe`). Upload in 16 MiB resumable chunks to `/state/software`, MD5/SHA-256/SHA-512 computed, Cisco's published MD5 or SHA-512 enforced if given. Stage at schedule time: free-flash check (`platform-software-oper`), SCP to `flash:` over the pinned SSH host key, `verify /md5`, RPC `Cisco-IOS-XE-install-rpc:install` (install add), status from `install-oper-data` by op uuid. Activate at the window: clock, busy, file present, save, RPC `activate` with `auto-abort-timer-val` (30–240 min UI). Poll every 30 s while reloading; commit (`install-commit`) after two polls on the new release; came back on the old release (after a down poll or by uptime) → rolled_back; still answering the old release 20 min later → failed. A restart and an update can't overlap on one switch.
- Connectors — `connector_hub` hello `software:<lease>:<offset>` streams the image (JSON header, 1 MiB frames, resumable); connectors cache by SHA-256 under their folder for 14 days and report progress/results in the channel message (`software` key; whitelisted result keys). Old connectors get a fixed "too old" outcome.
- API and data — `GET /timezones`, `POST /sites/{site}/timezone`, `GET`/`POST /devices/{uid}/restart`, `POST /devices/{uid}/clock`, `POST /restarts/{id}/cancel`, `GET /restarts?site=`, `GET /software/images`, `POST /software/uploads`, `PUT /software/uploads/{id}?offset=`, `POST /software/uploads/{id}/finish`, `POST /software/images/{id}/delete`, `GET`/`POST /devices/{uid}/software`, `POST /software/jobs/{id}/cancel`, `GET /software/jobs?site=`. `POST /settings/device-writes` takes `name` (`save_startup`, `restart`, `firmware`); `GET` adds `writes`. `config_save.enabled(c, name)`.
- Feature — Administrators can schedule a device restart at the site's local time. Stratum checks the device clock and NTP first and refuses if the time is off.
- Feature — Catalyst 9000 switches can be updated on a schedule: upload a Cisco image, Stratum copies and checks it on the switch ahead of time, activates it at the chosen time and rolls back on its own if the switch does not come back.
- Feature — Operations › Scheduled tasks lists upcoming and finished restarts and software updates, and the uploaded software images.
- Migrations — 050 (`sites.timezone`, `device_clocks`, `reboot_schedules`, `firmware_images`, `firmware_jobs`). Next free 051.
- Checks — Full root pytest on SQLite before rebase: 767 passed, 18 skipped, 1 asset-id failure fixed; after rebase test_reboots (16), test_software_updates (11) and `-k "uptime or restart or poll"` (52) pass. Ruff check/format on changed Python. Headless Chrome against a lab server with a simulated C9300 and poller: Device writes, clock check, time zone, restart scheduled and sent, update staged → activated → reloaded → committed on 17.15.03, and a rollback to 17.15.3; screenshots in docs/. Not run: PostgreSQL, a real switch or connector.
- Next — Run once on Sam's C9200 (26.2) at the connector site: needs `ip scp server enable`, privilege 15, install mode and a confirmed SSH key. Catalyst 9800 restarts exist in drivers (`RESTARTS`) but are not offered in the UI.
- Watch — Unverified on real gear: the `activate` RPC with `path` after `install add` (CLI equivalent `install activate file`), install-oper field names on 26.x, AOS-CX `booted_image`. HA: images live in `/state/software` on the uploading node, so share `/state` or upload on the worker node. Touches `drivers.py`, `connector.py` and `connector_hub.py`, which ship to connectors through signed releases.

## 2026-12-19 · Claude · Device uptime in every poll result

- Branch `claude/device-uptime` · base `75c620d` (`codex/one-command` after PR #24) · tip is the commit adding this entry. Sam asked for device uptime in the polling, at every vendor and at connector sites (C9200 on IOS XE 26.2 behind the Windows connector). Also item 2 of Sam's Colony API list.
- API and data — Every poll result (`devices.latest`, `samples.payload`, connection-free identity reads) gains `uptime_seconds`: integer seconds since the device last started, as of the result's `stamp`, or null. `booted_at = stamp - uptime_seconds`. No new reads except where noted:
  - NX-OS `show version` `kern_uptm_days/hrs/mins/secs`; EOS `show version` `uptime`; classic IOS `<host> uptime is …` (one system line, else null).
  - IOS XE and Catalyst 9800: one new RESTCONF GET `Cisco-IOS-XE-device-hardware-oper:device-hardware-data/device-hardware/device-system-data`, `current-time − boot-time` (both device clock, so clock skew does not matter). 404 → null, poll unaffected. Covers 26.x.
  - Junos: new RPC `get-system-uptime-information`, `system-booted-time/time-length` `junos:seconds`; dual RE / VC → null.
  - AOS-CX: `boot_time` added to the existing `/system` attributes (poller clock). SONiC: optional `openconfig-system:system/state/boot-time` (timeticks64 ns; seconds accepted).
  - UniFi members: from the console's existing `uptimeSec`. OS10, AOS-S and ArubaOS 8: null (no verified source; AOS-S `show uptime` needs a manager account via /cli).
- Connectors — `remote_results.Identity.uptime_seconds` (int, 0–20 years, optional); connectors get it with the next bundle, older ones send none. Connection tests (`ConnectionMonitor`) are unchanged.
- Restart detection — `poll.restarted()` compares the boot moment (`stamp − uptime_seconds`) with the last result that had uptime, looking past error polls to the newest online/partial sample, and emits new event **`poll.restarted` (1404, warning)** with `device_id`, `uptime_seconds`, `booted`, name, site, tenant. 120 s slack. Works for central and connector polls (both go through `poll.record`).
- Console — device page fact **Uptime**: "3 days 5 h · restarted <date>" (app.js `uptimeText`); demo data has uptime.
- Feature — Device pages show each switch's uptime and when it last restarted, for Cisco, Arista, Juniper, Aruba CX, SONiC and UniFi devices.
- Feature — Stratum logs "Device restarted" when a switch's uptime resets between polls.
- Migrations — None (JSON field). Next free 050 (scheduled reboot 050, coordinator reserved 051 for this branch but it is not used).
- Checks — Full root pytest on SQLite before rebase: 744 passed, 18 skipped, then the 5 call-count/fixture tests updated; after rebase test_platforms, test_wireless, test_uptime pass (26). New `test_uptime.py` (helpers, each vendor, connector contract, restart across failed polls). Ruff check/format on changed Python. Browser: demo device page at 1440×900 shows Uptime. Not run: PostgreSQL, real hardware.
- Next — Scheduled reboot can confirm a reboot with `uptime_seconds` / the `poll.restarted` event. Colony API: expose `uptime_seconds` in `/api/v1/summary`. Verify OS10 and AOS-S sources on a lab switch before filling them.
- Watch — IOS XE polls make one more RESTCONF GET (test_platforms call count 11). `ios_xe_identity` returns `uptime_seconds`; `Catalyst9800.collect` keeps it numeric (other identity fields go through `wireless_text`).

## 2026-12-19 · Claude · Save to startup at connector sites, turned on in Settings

- Branch `claude/save-startup-connector` · base `83f8870` (`codex/one-command` after PR #17) · tip is the commit adding this entry. Sam's switch is at a connector site and Sam wants no server commands, so the save now travels through site connectors and the on/off switch lives in the app.
- drivers.py — the fixed save calls moved here as `save_startup(platform, address, account, transport)` returning one of `SAVE_CODES` (saved, not_needed, refused, unconfirmed, unreachable, outside, unsupported). drivers.py is already in `connector_runtime.MODULES`; a new module would break every installed connector's updates.
- Connector path — `connector_hub.claim_poll()` adds `"save": config_save.claim(c, id)` (queued → sending). `connector.execute()` runs `save_startup` after a successful observe and before the backup read, returning `result["_save"]` (a code). `connector_hub.accept()` pops `_save` before `remote_results` validation and, only while the row is `sending`, hands the code to `poll.record()`, which stores `config_save.outcome(platform, code)`. A missing code (older connector) records a fixed "site connector is too old" message; a save queued after the job left waits for the next poll. Connectors update themselves to the server's version.
- Central path — same states; `poll.claim()` uses `config_save.claim`; `poll.once()` calls `drivers.save_startup`.
- Settings — new **Settings › Device writes** tab (platform administrators) with a Save to startup checkbox; `GET`/`POST /settings/device-writes`, table `write_settings(name, enabled, actor, updated)`, audited. `config_save.enabled(c)` is true when the `save_startup` row is on or `STRATUM_CHANGEGUARD=1`. Removed `./stratumctl config-save` and the `STRATUM_CONFIG_SAVE` compose variable (unreleased).
- Feature — Save to startup works for switches at connector sites, and a platform administrator turns it on in Settings › Device writes.
- API and data — `GET`/`POST /settings/device-writes` → `{enabled, forced, actor, updated}`. `config_saves.state` adds `sending`.
- Migrations — 049 `write_settings` (048 is `devices.ssh_key` from the routing PR). Next free 050 (the scheduled reboot thread is taking 050).
- Checks — test_config_save.py (vendor calls return codes, setting on/off and permissions, central queue → poll → outcome, hub exchange with a refused code, an older connector with no code, a save queued after dispatch, `connector.execute` with and without the flag); full pytest on SQLite 742 passed / 18 skipped; test_config_save on PostgreSQL 16; Ruff clean on changed files (gateway.py S110 is from PR #20); headless Chrome: device page off message, Settings toggle, then a save on a simulated IOS XE switch. Not run: a real connector or switch.
- Next — Other device writes (the scheduled reboot thread) should add their own `write_settings` row and checkbox on the same tab and reuse the claim/sending/outcome pattern.
- Watch — Touches `drivers.py`, `connector.py` and `connector_hub.py`, which ship to connectors through signed releases.

## 2026-12-19 · Claude · Rename the Dashboard tab to Network-wide

- Branch `claude/network-wide-tab` · base `83f8870` (`codex/one-command` after PR #17 merged) · tip is the commit adding this entry. Sam asked to call the Dashboard tab "Network-wide", as Meraki does.
- Label only: sidebar button text and tooltip (index.html), the `titles.dashboard` entry and the Site settings link (app.js), and two doc mentions (README.md, docs/administration.md). The page id stays `dashboard`, so `#/dashboard` links, permissions, the `dashboard` icon and saved state are unchanged. The page heading stays "Network overview". NOC dashboard is untouched.
- Feature — The Dashboard tab is now called Network-wide.
- API and data — None. Migrations — None.
- Checks — `node --check app.js`; test_app.py 14 passed. No test asserted the old label.
- Next — None.
- Watch — Branches that add text naming the "Dashboard" tab should say "Network-wide".

## 2026-12-19 · Claude · Routing works out of the box: IOS XE 26.x, on by default, SSH key trusted in the app

- Branch `claude/routing-iosxe-26` · base `78f11ec`, merged with `7bc3055` (`codex/one-command` after PR #15) · tip is the commit adding this entry. Sam's C9200-48P on IOS XE 26.2 showed "No collection profile" on Routing, and Sam wants it to work for every install with no `.env` or `known_hosts` edits.
- Cause — `routing.profile("iosxe", …)` stopped at 17.18; routing was off unless `STRATUM_ROUTING=1`; SSH reads (IOS XE, IOS, SONiC) needed a hand-made `DEVICE_KNOWN_HOSTS` file on the worker or connector.
- routing.py — IOS XE gate adds 26.1 and 26.2 (same widening as `drivers.XE_TABLES` in PR 14). `routing.enabled()`: on unless `STRATUM_ROUTING` is 0/false/off. `routing.host_key(c, uid)`: `devices.ssh_key`, else the Terminal setup key in `console_access.host_key`.
- drivers.py — `SSH_KEY`, `ssh_key_line`, `ssh_fingerprint`, `ssh_trust`, `ssh_offer`. `RoutingMonitor(…, host_key=)` trusts exactly that key (asyncssh known_hosts tuple), else `DEVICE_KNOWN_HOSTS`; with neither, or on `HostKeyNotVerifiable`, it sends nothing and sets `offer`; `observe(…, host_key=)` puts it in the sample as `ssh_key`.
- Poll and connectors — `poll.claim` adds `host_key`; the hub poll job adds `host_key` and `routing` from `routing.enabled()`; `connector.py` follows the job's `routing` and ignores its local `STRATUM_ROUTING` (the Windows box defaults to off). `remote_results.Identity` accepts `ssh_key` (pattern-checked). Older connectors ignore the new job field.
- API and data — `GET /devices/{uid}/routing` adds `enabled` and `ssh` (`fingerprint`, `algorithm`, `changed`) when a key waits for confirmation. New admin route `POST /devices/{uid}/ssh-key {fingerprint}` stores the offered key, sets `due=0`, audits "trust SSH key". Replace hardware clears `ssh_key`.
- Console — Routing shows the fingerprint with **Trust this SSH key and poll again** (`#route-trust` in index.html, network.js, style.css). Messages: off on this server, key to confirm or changed, "No routing snapshot yet".
- Deploy — compose.yaml, compose.ha.yaml, compose.connector.yaml default `STRATUM_ROUTING` to 1; Helm `routing: true`. Tests set `STRATUM_ROUTING=0` in conftest unless a test turns it on.
- Feature — Routing is collected by default, and Catalyst switches on IOS XE 26.1 and 26.2 are supported.
- Feature — Trust a switch's SSH key from the Routing page to start routing reads, for directly polled and connector sites alike. No server files to edit.
- Migrations — **048** `ALTER TABLE devices ADD COLUMN ssh_key TEXT` (public key line, not secret). Next free 049.
- Checks — Full root pytest on SQLite: 714 passed, 18 skipped. New `test_routing_ssh.py` (default on, key parsing, confirmed key only, offer when untrusted or changed, trust API incl. 409 and viewer, Terminal key reuse, remote result validation, connector follows server). Ruff check and format on changed files. Browser: Routing page at 1440×900 shows the key and trusts it (screenshot in the project files). Not run: PostgreSQL, Sam's switch, a real SSH login.
- Next — On Sam's server: update, open Routing, compare and trust the key. Windows app's routing checkbox is now ignored; remove or relabel it in the next MSI build. Widen IOS XE 26.3+ only after checking its output.
- Watch — Routing keeps its own copy of the XE pattern in `routing.py`; keep it in step with `drivers.XE_TABLES` (PR 14 edits the same compatibility-matrix line identically). Every poll of an untrusted SSH-routed switch reads its host key once (no login, 6 s cap).

## 2026-12-19 · Claude · Site-wide VLAN wizard finds Catalyst trunks and gives lines to paste

- Branch `claude/site-vlan-wizard` · base `00b88db` (`codex/one-command` after PR #21) · tip is the commit adding this entry. Sam's C9200-48P on IOS XE 26.2 (connector site) showed "No confirmed trunks", the approval only said "rehearsed", and VLAN 73 never reached the switch.
- Cause — (1) `drivers.Catalyst` never reported a port's switchport mode, so `workflows` found no trunks on any IOS XE switch. (2) For a switch `wizard_commands.supported()` does not cover (only C9300 17.12, N9K 10.3), the VLAN plan had `lines=[]` and no `reference`, so the review showed only a summary ("Ensure VLAN 73 …") with nothing to paste.
- drivers.py — new `switchports()`; `Catalyst.supplement` reads `Cisco-IOS-XE-native:native/interface` (4 s, 8 MiB) and keeps only `switchport mode` and the access VLAN from `switchport-config/switchport` (or `switchport` on older trees): port `vlan` becomes `"trunk"` or the access VLAN. Path per CiscoDevNet terraform-provider-iosxe `interface_switchport`. Same releases as XE_TABLES. No new result field, so the connector contract is unchanged.
- wizard_commands.py — `interface_name()` (shared by `compile_lines`) also accepts TwoGigabitEthernet and FiveGigabitEthernet.
- workflows.py — site-wide VLAN skips internal trunks such as AppGigabitEthernet; on IOS/IOS XE/NX-OS switches without ChangeGuard lines the plan carries `reference` lines (same `compile_lines` output) and notes, including one when no trunk was read.
- Fix — The site-wide VLAN wizard now finds the trunk ports on Catalyst IOS XE switches and, on switches Stratum does not configure directly, shows the exact lines to paste.
- API and data — Catalyst port `vlan` now holds `trunk` or the access VLAN (was null). Port wizards that refuse trunks (profile, port security, edge) now refuse real IOS XE trunks.
- Migrations — none. Next free 048.
- Checks — full pytest on SQLite 732 passed / 18 skipped; new test in test_workflows.py (C9200 26.2 reference lines, App port skipped, no-trunk note); test_compat_matrix IOS XE cases assert trunk and access VLAN; test_platforms IOS XE call count 9 → 10; Ruff clean. Not run: real hardware, PostgreSQL, browser.
- Next — Qualify ChangeGuard on C9200 / 26.x (archive rollback timer and `configure confirm` on a lab switch) so this applies instead of pasting. Writes through connectors are being fixed separately.
- Watch — Connector sites need the connector updated to this release before trunks appear (the connector runs drivers.py).

## 2026-12-19 · Claude · Save a switch's running configuration to startup

- Branch `claude/save-startup-config` · base `af09456` (`codex/one-command` after PR #20) · tip is the commit adding this entry. Sam asked for a way to save the running config to the startup config, across every vendor Stratum supports.
- config_save.py (new, root, in the Dockerfile) — one fixed, documented save call per platform, no command input: NX-API CLI `copy running-config startup-config` (cli_show_ascii), eAPI `enable` + `copy running-config startup-config`, IOS XE and Catalyst 9800 RESTCONF `POST /restconf/operations/cisco-ia:save-config`, classic IOS `write memory` over SSH with DEVICE_KNOWN_HOSTS, AOS-CX `PUT {api}/fullconfigs/startup-config?from={api}/fullconfigs/running-config`, AOS-S REST v7 `/cli` `write memory`. Junos and UniFi report "nothing to save"; OS10, SONiC and ArubaOS 8 are not sent and the console shows the CLI command. Outcomes are fixed sentences (saved, refused with the access needed, unreachable, not confirmed); raw replies are never stored.
- Flow — `POST /devices/{uid}/save-config` (admin, scoped) queues a row and sets `due=0`; `poll.claim()` adds `save`; `poll.once()` sends the save after a successful observe and before the backup read; `poll.record()` stores the outcome (a failed poll stores "unreachable", nothing sent). Requests expire after 15 minutes. Request and outcome are audited. Refused for connector sites (claim already skips them) and UniFi members.
- Gate — device writes stay off: `STRATUM_CONFIG_SAVE=1` (`./stratumctl config-save on|off`, compose `api` env) or the existing `STRATUM_CHANGEGUARD=1`. The worker needs no flag; the API gates the queue.
- Registry — new capability `save_config` on nxos, eos, iosxe, ios, aoscx, aoss, c9800; platforms.js and the docs/drivers.md matrix regenerated.
- Console — device page **Save to startup** next to Configure (admins; hidden in the offline demo and for UniFi members), with a status line that follows the queued save until it finishes.
- Feature — Switch pages have a Save to startup button that copies the running configuration to the startup configuration on Cisco, Arista and HPE Aruba switches, once an administrator turns it on.
- API and data — `GET`/`POST /devices/{uid}/save-config` → `{support, detail, enabled, blocked, last}`. New table `config_saves` (one row per device).
- Migrations — 047 `config_saves` (045 `console_access`, 046 `console_relays` were taken first). Next free 048.
- Checks — new test_config_save.py (each vendor call through MockTransport, refusals and outage mapping, registry parity, queue → poll → outcome, failed poll, expiry, Junos and OS10 rules); full pytest on SQLite 711 passed / 18 skipped; test_config_save and test_backups on PostgreSQL 16; Ruff clean; `node --check app.js`; headless Chrome against a local server with a simulated IOS XE switch (saved, and the writes-off message). mypy errors in drivers.py are pre-existing. Not run: real hardware, `tests/browser.cjs` end to end, Docker image smoke.
- Next — Codex: connector support (job `save` flag, `config_save` in `connector_runtime.MODULES`, a `_save` result the hub records) and lab checks per platform. The port security thread can call `config_save.save()` after applying MACs.
- Watch — Touches `poll.py` claim/record, `api.py`, `stratumctl`, `compose.yaml`, `platforms.py` (coordination files) and claims migration 047.

## 2026-12-19 · Claude · Add and remove port security MACs, and read Catalyst IOS XE 26.x tables

- Branch `claude/port-security-macs` · base `fa74ce7` (`codex/one-command` after PR #10) · tip is the commit adding this entry. Sam asked to add MACs to a switch port's port security from the port panel and to list the allowed MACs. His C9200-48P on IOS XE 26.2 showed "Secure MAC table unavailable" and "No current MAC table for this switch".
- Cause — `drivers.XE_TABLES` allowed only 16.12 and 17.3–17.18, so `Catalyst.supplement` skipped every optional table (MAC, LLDP, CDP, ARP, psecure) on 26.x. YangModels `vendor/cisco/xe/2611` and `2621` carry the same six oper models as 17.18.1 with only added leaves, so XE_TABLES now includes `26.[12]` (this also widens `config_reader.RELEASES["iosxe"]`). New `XE_SECURE` (17.6+ and 26.1/26.2): a RESTCONF 404 on psecure-oper is an empty table (`_secure=[]`), so ports read "No secure addresses on this port" instead of unavailable.
- ChangeGuard intent `port_security` (workflows.py `port_security_plan`, wizard_commands.py `secure_mac`/`port_security_lines`, site_guard.py) — fields `action` add/remove, `mac`, optional `voice=yes`, `source` static/sticky. Admin only. One IOS XE or NX-OS access port. Plans read the newest `wired_reports` secure list to refuse duplicates and require removals to match a static/sticky entry (and its voice/source) from the last poll. Lines compile from fields only, so connectors reproduce them. Deploys on the usual `supported()` targets (C9300 17.12, N9K 10.3); otherwise, and for Nexus removals, the plan carries `reference` lines and a note, `lines=[]`, so `apply_blocked` and a rehearsal.
- Console — app.js port-security box: **Add MAC** and per-row **Remove** for admins (IOS XE/NX-OS access ports, fresh poll); workflows.js `editPortSecurity` dialog; non-reference plans now show device notes. style.css for the buttons.
- Feature — Add or remove allowed MAC addresses on a switch port's port security from the port panel, reviewed and applied through ChangeGuard or given as lines to paste.
- Fix — Catalyst switches on IOS XE 26.1 and 26.2 now show their MAC table, neighbors and port security addresses.
- API and data — `POST /change-plans` and `/changeguard` accept kind `port_security`. No new routes. Migrations — None. Next free 047 (045 `console_access`, 046 claimed by the save-to-startup branch).
- Checks — full pytest 704 passed / 18 skipped before the last two small edits; test_changeguard (new: ChangeGuard apply, validation refusals, connector recompile, by-hand plan for C9200 26.2), test_wired (26.x tables, 404 empty secure table; two older assertions updated for the empty-table rule) rerun after them. Ruff check, ruff format on touched files, `node --check` on every root JS file. Playwright on the offline demo (dc1-spine-01 Ethernet1/36): Add MAC and Remove buttons and both dialogs; added the same steps to `tests/browser.cjs` (not run end to end: it stops at the Sites connector step on this base). Not run: a real switch.
- Next — Sam's switch is a C9200 on 26.2, outside `supported()`, so it gets lines to paste. Qualifying ChangeGuard (archive rollback timer, `configure confirm`) on C9200/C9300 26.x would let these and description/VLAN edits deploy there; it needs a lab switch first.
- Watch — Sam's switch is polled by a site connector, so the 26.x read fix reaches it only once that connector runs this release (drivers.py ships in the connector bundle).
- Watch — The site clients list branch (Claude, in progress) also reads MAC tables; it was told XE_TABLES changes here. `routing.py` keeps its own 17.18 cap.

## 2026-12-19 · Claude · Remote console for switches at connector sites

- Branch `claude/console-over-connector` · base `78f11ec` (`codex/one-command` after PR #13) · tip is the commit adding this entry. Sam's site is polled through the Windows connector, so the Terminal said it only reaches switches the server polls.
- Migrations — **046** `console_relays(id, tenant, site, kind key|session, request encrypted {address, login, host_key, token}, token_hash, claimed_by, result, expires)`. Next free 047.
- Flow — `console_relay.py`. API `request()` → hub `exchange()` hands at most one request per exchange to a non-standby connector of the site (`claim`, checked with `allowed()`), `jobs["console"]`; key results come back in `message["console"]` (`accept`). Session: connector dials `outbound()` again and sends hello `console:<id>:<token>`; `connector_hub.converse` branches to `console_stream()` before `authenticate`, checks the certificate's connector claimed it, replies `console`, then `arrive()` (tunnel: API process) or `forward()` (direct hub → `ws://api:8000/stratum/console-relay/{id}` with `X-Stratum-Relay`, token consumed there). `gateway.relayed()` waits up to 20 s and runs the usual `pump()` over `RemoteProcess` (JSON frames `data`, `resize`, `ready`, `closed`).
- Connector — `connector.py`: `console_work()` from the exchange; `console_key()` (`drivers.host_key`, moved from gateway) and `console_session()` (SSH with `import_known_hosts(pin)`, max 4, 30 min). Old hubs never send `console`; old connectors ignore it and the API answers 504 "did not answer … up to date".
- API and data — `console_host_key()` reads directly or through the connector and computes the fingerprint server-side. `unavailable()` no longer refuses connector sites. File grants stay server-polled only.
- Feature — The Terminal works for switches at sites polled by a site connector: the connector runs SSH and Stratum relays the session.
- Browser — `tests/browser.cjs` expected "Monitoring only" for a switch without console access; since PR #12 the panel says "Not set up" and offers **Read SSH key**. Updated (it failed there on `codex/one-command`). Not run here: Playwright's browser download is blocked in this environment.
- Checks — pytest: new `test_console_relay.py` (key read through the hub exchange, 504 when unanswered, site and network scoping, one-time token, browser terminal relayed, hub handoff, connector SSH against a real asyncssh server with right and wrong pinned key, key reports) and the full root suite. Not run: a live connector, Cloudflare, the Windows app.
- Next — HA with several API nodes: route the stream to the node holding the terminal.
- Watch — Touches `connector.py` and `connector_hub.py` (exchange keys `console`); coordinate with connector work. Sites need the connector code update before consoles work.

## 2026-12-19 · Claude · VLANs at a site with their subnets

- Branch `claude/site-vlans` · base `78f11ec` (`codex/one-command` after PR #13), merged with `7864a81` (after PR #18, Clients is the one client list) · tip is the commit adding this entry. Sam asked for a "VLANs" tab that shows all VLANs at a site and their subnets, based on the clients on the switches and wireless.
- Console — new `vlans.js` (`siteVlans`) and **Network → VLANs** (`#/vlans`, title "VLANs"; also **VLANs** on each Sites row and in Site settings). Reads `GET /wired?site=` (administrators), `GET /wireless/clients?site=` and `GET /devices/{id}/routing` for each switch at the site, in parallel, and builds one row per VLAN: Subnets, Clients, Wired, Wireless, SSIDs, Switches. Gateway subnets = `Connected` IPv4 routes whose interface is `Vlan|Vl|irb|BVI` + number (one line per prefix and VRF). Client IPv4 addresses outside every gateway subnet of their VLAN add a /24 "From client addresses". Wired VLAN = best `monitor.explain` sighting's `vlan`. Wireless VLAN = the VLAN the station MAC was learned on by a switch, else the VLAN whose gateway subnet holds its IP, else "VLAN not reported". Selecting a VLAN opens its client list (paged by 50). In the offline demo it uses `sampleRoutes()`. New nav icon `vlans` (vector). Dockerfile `COPY`, `.dockerignore`, `index.html`, `test_app.py` asset lists.
- Feature — Network › VLANs lists every VLAN at a site with its subnets and the wired and wireless clients on it.
- API and data — Only a static route, `GET /vlans.js`. No server merge; a site with many switches makes one routing read per switch. `monitor_only` accounts cannot open it.
- Migrations — None. Next free 046.
- Checks — `node --check` on changed scripts; pytest test_app, test_deploy (63 passed, 2 skipped); offline demo in Chrome (Playwright) at 1440×960 and 390×844 for Central DC and East DC: VLAN rows, gateway grouping, detail list and paging. New `tests/browser.cjs` step after Clients (offline demo re-checked after the merge with PR #18). Full `tests/browser.cjs` not green on this base before this change: it stops at the Terminal "Monitoring only" step (line 314) and, past that, at a Sites fill (`downtown-01`). Not run: real switches or controllers, PostgreSQL (no server change).
- Next — On Sam's lab, check that C9800 stations pick up a VLAN through the WLC uplink switch, and that Catalyst SVIs appear (needs routing collection and PR 14's IOS XE 26.x MAC tables). Controllers could report the client VLAN directly (C9800 `client-oper` / UniFi `stat/sta` `vlan`) — that is driver work for Codex. If sites get large, move the merge into one `GET /sites/vlans` endpoint.
- Watch — Touches `app.js` (titles, render, routeHash, accessible, site actions, site links), `index.html` nav, `style.css`, `Dockerfile`, `.dockerignore`. The Clients rework thread edits the same `app.js` and nav blocks; expect small, mechanical conflicts. Does not change `siteclients.js`, `monitor.js` or `drivers.XE_TABLES`.

## 2026-12-19 · Claude · Clients is the one place for clients

- Branch `claude/clients-hub` · base `78f11ec` (`codex/one-command` after PR #13), merged with `f78cd5c` (after PR #16) · tip is the commit adding this entry. Sam saw two client lists and asked for Clients to be the central spot, filterable by wired and wireless, with an Ethernet icon for wired and a Wi-Fi icon for wireless. On Sam's server the page also said "Wired clients need an administrator account" to an administrator.
- Console — Removed the **Wired clients** nav page (`#wired-view`), the **Clients** tab under Wireless (`#clients-view`) and `clients.js` (also from `api.py`, Dockerfile, `.dockerignore`, `test_app.py`). `navigate()` and `readRoute()` send `wired` and `clients` to `site-clients` with `siteClients.preset('wired'|'wireless')`. `monitor.clients()` stays for the diagram's client search. `siteclients.js`: first column **Connection** with an Ethernet cable icon (wired) or Wi-Fi arcs that fill with RSSI (wireless; good/fair/weak tones), SSID filter, "Weakest signal first" sort, signal and channel in Connected to, name and MAC open the port or the client panel. The admin message now shows only to non-administrators; `/wired` is read whenever the site has switches, and the note names each switch that adds no wired clients and why (no current poll / last poll returned no MAC table), and says wireless clients appear after the controller's next successful poll.
- Feature — Clients is now the one place for wired and wireless clients, with an Ethernet or Wi-Fi icon for each and filters for wired, wireless and SSID. Wired clients and the Wireless clients tab open it.
- Fix — The Clients page no longer tells administrators that wired clients need an administrator account; it names the switches that have not reported a MAC table instead.
- API and data — `GET /clients.js` static route removed. No other API change. Migrations — None. Next free per NEXT.md.
- Checks — `node --check`; offline demo in Chrome (Playwright): 22 illustrated nav icons, no Wireless Clients tab, columns, icons, wireless filter and search, station panel, `navigate('wired')` presets the wired filter, MAC opens the port. pytest test_deploy, test_app, test_wired, test_wireless (72 passed, 2 skipped); Ruff on api.py. `tests/browser.cjs` updated (wired, wireless and site-clients steps) but not run end to end here.
- Next — Sam's empty list was data, not the page: the Catalyst returned no MAC table (IOS XE 26.2, PR #14 widens `XE_TABLES`) and the 9800 had no current report. Re-check once those land.
- Watch — Touches `app.js` (titles, render, navigate, readRoute, accessible), `index.html` nav and wireless tabs, `ap.js`, `api.py` static routes, `style.css`, Dockerfile.

## 2026-12-19 · Claude · Guided single sign-on setup with Microsoft 365 as an enterprise application

- Branch `claude/m365-sign-in-setup` · base `fa74ce7` (`codex/one-command` after PR #10) · tip is the commit adding this entry. Sam asked for Microsoft 365 sign-in set up in the GUI as an Entra enterprise application, as a guided walkthrough with every field needed, and an Authentication setting to choose SAML or other common protocols.
- sso.py — Settings are now a list of **connections** (`Settings.connections`, at most 12), each `{id, protocol: saml|oidc, vendor: entra|duo|okta|google|other, label, enabled, SAML fields, OIDC fields, mappings}`. The id (`[a-z0-9-]{2,32}`) is in its URLs and `users.sso_provider`. `read()` converts stored `{duo, entra}` settings to connections `duo`/`entra` (same URLs, accounts and secret; the secret blob becomes `{"client_secret": {id: value}}` on the next save). SAML is generic: `metadata_url` is fetched (HTTPS only, no redirects, 1 MB) on save when new, by **Check**, and once when a signature fails (certificate rollover); every signing certificate in the metadata is kept and tried. Entra SAML defaults: groups from the Microsoft groups and role claim URIs, display name claim, a clear error for the `groups.link` overage. OIDC is generic: discovery at `<issuer>/.well-known/openid-configuration` (issuer must match), `client_secret_basic`, configurable username claim, groups claim and scopes; vendor `entra` keeps the tenant discovery, `client_secret_post`, tid check and Graph overage. `check()` replaces the per-provider test in api.py.
- api.py — `/auth/sso/{id}/start`, `/auth/oidc/{id}/callback`, `POST /auth/saml/{id}/acs` (the CSRF exemption is now a regex for this path), `/auth/saml/{id}/metadata` (404 for unknown ids), `/settings/authentication/test/{id}`. `/auth/providers` entries gain `vendor`. `/account` gains `sso_label`. Serves `signin_setup.js`.
- Console — new `signin_setup.js` (Dockerfile, .dockerignore, index.html, test_app asset lists) holds the whole Authentication tab; the old Duo/Entra form and its handlers are gone from `settings.js` (only the `authView = null` reset on tab switch remains). Overview table of sign-in methods plus break-glass radios (auto-save). **Add sign-in method** → six steps: Choose (provider cards + SAML/OpenID Connect) → Create the app (vendor steps with copy buttons, SP metadata download) → Send groups (+ advanced claim names) → Connect (metadata URL / XML / by hand; shows what was read before continuing) → Access (group mappings) → Turn on (label, enable, Check, sign-in link). Each step saves with the method off; cancelling a new, unconnected method removes it. Sign-in page shows the Microsoft four-colour mark for vendor `entra`. CSS replaces the `#auth-settings` rules in style.css.
- db.py — `--sso-off` turns off every connection (and legacy keys).
- Feature — Settings › Authentication has a guided setup for single sign-on: Microsoft 365 as an enterprise application (SAML) or app registration, Duo, Okta, Google Workspace, or any SAML 2.0 or OpenID Connect provider, with every value to copy shown and the provider's metadata read for you.
- Feature — Several sign-in methods can be on at once, and Microsoft 365 certificate changes are picked up from the metadata URL automatically.
- API and data — `GET/POST /settings/authentication` body changed from `{duo, entra, local}` to `{connections: [...], local}` (old stored rows are upgraded on read; no other client used it). Routes above take any connection id. No table changes.
- Migrations — None. Next free 045 (PR #12 claims 045 on `claude/console-in-app`; check before claiming).
- Checks — `test_sso.py` 10 passed (new: Microsoft 365 enterprise app with Entra-shaped metadata, two certificates, rollover refresh, forged key refused, groups.link; metadata URL errors; generic OIDC with Basic auth and issuer mismatch; old settings upgrade, removal ending sessions, 404 metadata). Full pytest on SQLite (see PR). Ruff check and format clean; mypy on sso.py/api.py/db.py shows only the existing drivers.py and site_install.py errors. Chrome at 1440 px and 390 px: Microsoft 365 setup end to end with simulated metadata, every vendor/protocol combination to the Connect step, no page errors, start redirects to the Microsoft saml2 URL. Not run: PostgreSQL, a real Microsoft 365/Duo/Okta/Google tenant, `tests/browser.cjs` (stops at the Sites connector step on this base).
- Next — Sam: after merge and upgrade, follow Settings › Authentication › Add sign-in method › Microsoft 365. Codex: please run PostgreSQL `test_sso.py`; LDAP or RADIUS were deliberately not added (see docs/sso.md).
- Watch — 2026-12-18 entries moved to the archive (log was over 25 KB). Touches api.py SSO routes, `settings.js` (auth code removed), index.html (one script tag), Dockerfile line 20, style.css auth block. PR #12 also touches api.py, index.html and style.css in other places.

## 2026-12-19 · Claude · Draw each switch face after the real model

- Branch `claude/real-switch-faces` · base `fa74ce7` (`codex/one-command` after PR #10), merged with `78f11ec` (after PRs #12 and #13) · tip is the commit adding this entry. Sam asked for the switch face to match each device's actual front panel; their C9200-48P showed its uplink module as four RJ45 jacks plus a separate Te row.
- Data — New generated `switch_models.js` (79 KB, 907 models: Catalyst 9000/2960-X/3650/3850/1000/1300, Nexus 3000/9300, Arista 7000/720, Juniper EX/QFX5000, Dell S4/S5/N3/Z9, Aruba CX and AOS-S) from the NetBox device-type library (CC0 1.0, commit in the file header) by new `switch_models.py`. It lists built-in front-panel ports and media per model; management, console, stacking and module-bay ports are left out. `hardware()` prefers it over the old hand catalog (kept as fallback).
- visuals.js — `panels`: about 35 model families drawn from a small layout notation (blocks, rows, uplink plates, `nm` network module, rear panel, management/console, vendor label), each checked by hand against the library's front drawings. Unknown models keep the generic blocks of 12. Vendor finishes (`skin-silver`, `graphite`, `slate`, `black`, `white`) replace the Stratum orange rails; the left grille is now the vendor and model label. Catalyst module cages (Gi/Te/Twe/Fo on one cage) collapse to one socket showing the interface in use; module `Gi` is SFP. Jack rows use `top`/`middle`/`bottom` classes instead of nth-child. `switchFace` also exports `modelData` and `panelFor`.
- Fix — The Catalyst 9200 and 9300 uplink module shows one row of SFP cages instead of RJ45 jacks plus a second row of 10G ports.
- Feature — Switch faces now look like the real switch: port blocks, uplink modules, rear ports and console placed where the model has them, in the vendor's colours, for about 35 Cisco, Arista, Juniper, Dell and Aruba families, and with each model's full port list for 900 models.
- API and data — `GET /switch_models.js` (static asset, added to the Dockerfile and `.dockerignore`). No route changes otherwise. Migrations — None. Next free 045.
- Checks — `node tests/switch_face.cjs` (23 layouts plus new checks: Catalyst shared cages, Arista middle cages, 3-row 2U panel, rear panel, model lookup, and every layout names only ports its model has), `node --check`, Ruff on `switch_models.py`, pytest `test_app.py test_deploy.py`. Offline demo in Chrome: seven devices at 1376 px (faces fit the detail view without scrolling) and 390 px. `tests/browser.cjs` still stops at the Sites connector step (`#connector-name`) on this base before reaching the face section, as on the base; its face assertions (54 jacks, 6 wide, labels) were checked with a separate demo script. Not run: full pytest, PostgreSQL, hardware.
- Next — Codex: when `browser.cjs` passes the connector step again, confirm the Central DC face section passes and refresh the switch-face screenshots. Refresh the model table with `python switch_models.py <library clone>` (see docs/switch-face.md).
- Watch — Touches `visuals.js`, `style.css` (switch face block), `index.html` script list and the Dockerfile `COPY` list. Layouts are checked against drawings, not hardware (NEXT.md item 9 "switch face port maps per model").

## 2026-12-19 · Claude · Clients at a site, wired and wireless, with IP and MAC

- Branch `claude/site-clients` · base `fa74ce7` (`codex/one-command` after PR #10), merged with `880c093` (after PR #12) · tip is the commit adding this entry. Sam asked for a "Clients" section at a site that lists every wired and wireless client with its IP and MAC.
- Console — new `siteclients.js` and **Network → Clients** (`#/site-clients`, title "Clients"; also **Clients** on each Sites row and in Site settings). Reads `GET /wired?site=` (administrators) and `GET /wireless/clients?site=` in parallel and merges them in the browser: one row per MAC; a station a controller reports wins over its switch-learned MAC; a wired MAC on several ports keeps the lowest `monitor.explain` rank. Columns Client, IP address, MAC address, Type, Connected to (switch · port with VLAN, or AP with SSID and band), Site (no site chosen), Last poll. Tiles Clients / Wired / Wireless / No IP reported act as filters; search, wired/wireless filter, sort by name, IP (numeric), MAC or connection, paging by 50. Rows open the switch port, the client panel or the AP drawer. `monitor.js` exports `tag` and `valid`; `ap.js` opens the client panel from the new view too. New nav icon `clients` (vector). Dockerfile `COPY`, `.dockerignore` and `index.html` list the new script.
- Feature — Network › Clients lists every wired and wireless client at a site with its IP address and MAC address, and what it connects to.
- API and data — Only a static route, `GET /siteclients.js` in `api.py` (with `test_app.py` asset lists). Viewers get wireless rows only (with shortened MACs), like the existing pages; `monitor_only` accounts cannot open it.
- Migrations — None. Next free 045.
- Checks — `node --check` on changed scripts; offline demo in Chrome (Playwright) at 1440×900 and 390×844: Sites → Clients, wired/wireless filters, unique MACs, search, station panel and port detail open. New `tests/browser.cjs` step after Wireless clients (not run end to end here: the suite stops at the Sites connector step on this base, see the entry below). pytest test_deploy, test_app, test_wired, test_wireless (72 passed, 2 skipped); Ruff on api.py. Not run: real switches or controllers, PostgreSQL (no server change).
- Next — Check on Sam's lab that a C9800 or UniFi station's MAC collapses with the switch-learned one (MAC formats are compared as bare hex). A server-side `GET /sites/clients` would be the next step if a site lists thousands of clients.
- Watch — Touches `app.js` (titles, render, accessible, site actions), `index.html` nav, `ap.js`, `monitor.js` exports, `style.css`, `Dockerfile`, `.dockerignore`. Coordinate with PR 12 (terminal) and the Microsoft 365 sign-in work if they edit the same nav or `app.js` blocks.

## 2026-12-19 · Claude · Set up the remote console from the device page

- Branch `claude/console-in-app` · base `cc647a4` (`codex/one-command` after PR #11) · tip is the commit adding this entry. Sam wants the Terminal to work for every switch from the app, with no per-device server commands or grant files.
- Migrations — **045** `console_access(device PK → devices ON DELETE CASCADE, host_key known_hosts line, secret encrypted [user, password] or NULL = monitoring login, access observe|configure, actor, stamp)`. Next free 046.
- API and data — `GET /devices/{uid}/access` adds `setup` (why setup is unavailable, or null), `configured`, `monitoring_login`. New admin routes: `POST /devices/{uid}/console-setup/key` (reads the SSH host key with no login; returns `fingerprint`, `algorithm`), `POST /devices/{uid}/console-setup {fingerprint, access, username?, password?}` (re-reads the key, 409 if it changed), `POST /devices/{uid}/console-setup/remove`. Audited.
- Gateway — `grant(user, row, c)`: operator file grants first, then `stored_grant()` for any admin in scope (expires `FOREVER`). `unavailable()` gives fixed reasons (`STRATUM_CONSOLE=off`, connector site, outside management networks). DB entries carry `host_key` and connect with `asyncssh.import_known_hosts`. The monitoring login is used without its `;pin=`. `host_key()`/`known_hosts_line()` moved here; `console_grants.py` reuses them. Offboard purge and Replace delete `console_access`.
- Console — Terminal panel: **Read SSH key** → fingerprint → monitoring login or another → Configure/Observe → **Trust this key and turn on console**; **Change SSH login or key** when configured.
- Feature — Turn on a switch's Terminal from its device page: confirm its SSH key and use the monitoring login or another login. No server commands.
- Checks — pytest: new `test_console_setup.py` (monitoring login opens a session with the bare login and the pinned key only, another login stored encrypted, remove, wrong fingerprint, connector site, viewer, `STRATUM_CONSOLE=off`, offboard), updated `test_network.py`, `test_console_grants.py`, and the full root suite. Not run: browser check of the panel, Sam's switch.
- Next — Console for connector sites would need SSH carried over the connector link (connector code, coordinate with that work).
- Watch — The browser must use the HTTPS origin Stratum knows (`STRATUM_CONSOLE_ORIGIN` or the public URL); a LAN `http://` address cannot open the console.

## 2026-12-19 · Claude · Simplify the Settings update tab and make in-app updates dependable

- Branch `claude/simple-updates-tab` · base `8003a76` (`codex/one-command` after PR #9) · tip is the commit adding this entry. Sam asked for a simpler Updates tab that works every time.
- Problems found — During a build (minutes) the updater wrote no heartbeat, so the page said "updater not running" mid-update and refused requests. Services were stopped for the whole build. A failed fetch kept offering a stale update, and a failed update hid itself ("up to date"). Git errors reached the page raw. The updater never ran its own new code after an update. "Check now" looked like it did nothing until the next slow refresh.
- updater.py — Background heartbeat thread writes `/state/update/heartbeat` every 5 s (updates.py takes the newer of it and status.json). Update order is now check → download → build (old version keeps running) → stop → backup → start → health → verify; a failed build resets the code, rebuilds the old images and stops nothing. Rollbacks follow the same order. `explain()` turns token, missing-branch and offline Git errors into one sentence with the fix; a failed check clears `available`. `checking` flag while fetching. After any outcome the updater checks again. When an update changes `updater.py`, `system_backup.py` or `Dockerfile.updater`, a short-lived `<project>-updater-restart` helper container recreates the updater on its new image (never fails the update). On start the updater keeps the last run and checks once. Status adds `folder`.
- Console (settings.js, style.css) — Updates tab is one status card (up to date / available / updating with live steps / could not check / off with a copyable `stratumctl updates on` command), the last run folded to one line (opens by itself on failure, with a plain-words outcome), two auto-saving selects, and rollback folded into "Roll back to an earlier version". "How your data is kept" panel and Save button removed. The page reloads itself when the running commit changes. Failed state label is "Failed, nothing changed".
- Feature — Settings › Updates is now one simple card that says whether Stratum is up to date and offers the one button to press, with the last update and rollback folded away.
- Fix — Updates no longer report the updater as stopped during a long build, keep monitoring running while the new version builds, and explain GitHub token problems in plain words.
- Fix — A failed update is offered again instead of showing "up to date", and the updater restarts on its own new code after an update that changes it.
- API and data — `GET /system/update` adds `checking` and `folder`; `enabled` also reads the heartbeat file. No new routes.
- Migrations — None. Next free 045.
- Checks — pytest (test_updater.py: build-first order, failed build changes nothing, refused fetch explained, heartbeat, updater restart, restart keeps last run), full pytest, Ruff. Real Docker Compose lab (SQLite, local Git origin, lab-only updater image because the sandbox cannot reach the Alpine mirror): installed, `stratumctl updates on`, three updates through the page in a browser (about 55 s each, including one that restarted the updater), a failed build (nothing stopped), and a release failing `update_check.py` that restored the backup and previous version by itself. Not run: PostgreSQL, a real GitHub token, the Alpine updater image. `tests/browser.cjs` stops at the Sites connector step (`#connector-name`) on this base before reaching Settings, before and after this change; its Settings section passes when run alone.
- Next — Codex: please run `tests/browser.cjs` end to end once the connector thread lands, and check the Alpine `Dockerfile.updater` image on the release-candidate CI. The first upgrade onto this branch must use `sudo ./stratumctl upgrade` so the updater image is rebuilt; after that the updater refreshes itself.
- Watch — Touches `updater.py` and `settings.js` (coordination files). No connector files changed. CHANGELOG-AGENTS entries from 2026-12-17 moved to the archive (log was over 25 KB).

## 2026-12-19 · Claude · One command to turn on the remote console for a switch

- Branch `claude/console-grant` · base `8003a76` (`codex/one-command` after PR #9) · tip is the commit adding this entry. Sam's Catalyst came online and the Terminal said an administrator must grant SSH access, which needed a hand-written grant file.
- stratumctl — `console-grant SWITCH [--days N] [--for USER] [--observe] [--remove]`: runs new `console_grants.py` in a one-off `api` container as root with `./console-secrets` at `/grant-out`; reads the host key with `asyncssh.get_server_host_key` under the gateway's kex and host key policy (no login), asks to confirm the SHA-256 fingerprint and for the console login, writes `grants.json` and `known_hosts` (0600, uid 10001), replacing this switch's earlier entries. Sets `STRATUM_CONSOLE_GRANTS=/console-secrets/grants.json` and recreates `api` when it was unset. Refuses connector-polled sites, controllers, UniFi and HA nodes.
- Console — the Terminal notice names the command.
- Feature — `./stratumctl console-grant SWITCH` turns on the remote console for a switch after you confirm its SSH key.
- API and data — None. Migrations — None. Next free 045.
- Checks — pytest: new `test_console_grants.py` (grant and key files, replace and remove, refusal paths, the API's `/access` accepts the grant, host key from a real asyncssh server), test_deploy, test_hardening. Not run: the command on a Docker host, Sam's switch.
- Next — Console through site connectors is not supported (the gateway requires the server's own collector).
- Watch — The browser must use the origin in `STRATUM_CONSOLE_ORIGIN` or the public URL, so a LAN `http://` address cannot open the console.

## 2026-12-19 · Claude · Quick Delete button and a clearer RESTCONF error

- Branch `claude/device-delete` · base `f887d2d` (`codex/one-command` after PR #8) · tip is the commit adding this entry. Sam asked for an easy delete with a 10-second confirm timer, and the trusted 9800 then failed with the generic "Check credentials, platform and API support".
- Console — Device page **Delete** (admins, not UniFi members): one dialog, the Delete button unlocks after a 10-second countdown (Sam asked for it), then calls the existing `POST /devices/{uid}/offboard` with `history=delete`, `snmp=keep` and the device name. No API change. Offboard stays for archives and removal lines.
- Drivers — `observe()` on IOS XE and Catalyst 9800 now says `RESTCONF_EMPTY` ("RESTCONF returned no data. Enable restconf … privilege 15 account.") instead of the generic reason when the reads return nothing usable.
- Feature — Device pages have a Delete button that removes a device and its history after a 10-second countdown.
- Fix — Catalyst and Catalyst 9800 polls that get no RESTCONF data now say to enable restconf and use a privilege 15 account.
- Migrations — None. Next free 045.
- Checks — pytest: test_device_pins, test_offboard, test_compat_matrix, test_wireless, test_wireless_matrix, test_app, test_connection (260 passed). Not run: browser check of the dialog.
- Next — Classic IOS polls need `DEVICE_KNOWN_HOSTS`; an SSH host-key "trust on confirm" like the HTTPS pin would remove that step. Not started.
- Watch — None.

## 2026-12-19 · Claude · Trust self-signed switch certificates by fingerprint

- Branch `claude/switch-cert-pin` · base `b0b15e5` (`codex/one-command` after PR #7) · tip is the commit adding this entry. Sam's Catalyst (IOS XE, RESTCONF) showed "Connection or TLS failure": its built-in self-signed certificate cannot be verified by any `DEVICE_CA` bundle, so every poll stopped at the handshake.
- API and data — `POST /devices/{uid}/certificate {fingerprint}` (admin, scoped, audited `trust certificate`): accepts only the fingerprint the latest sample reported, stores the account as `<login>;pin=<sha256>` (replacing an earlier pin) and sets `due=0`. `remote_results.Identity` gains optional `fingerprint`, so connector poll results may carry it (Check already did).
- Drivers — `drivers.account()` splits login and pin; `device_trust()` picks `pinned_transport` (the UniFi pinning code) when a pin is set. Used by `HttpsMonitor.client`, `ArubaMobility`, `ArubaSession` login, and `ssh_connect` strips the pin, so SSH paths (terminal, guard, vPC, routing, config reads) never send it. `PINNABLE` lists the HTTPS platforms; UniFi keeps `site;pin=;port=`. `certificate_problem()` gives fixed reasons: untrusted or changed certificate plus the fingerprint (read again without sending anything), or "Connection refused on port N". `pin_context()` now allows `SECLEVEL=1` for 1024-bit built-in certificates; the pin compares the exact certificate.
- Console — Switch and wireless controller pages (Catalyst 9800, Aruba Mobility) show the fingerprint and **Trust this certificate and poll again** when a poll reports one. Add switch: Test connection offers **Trust this certificate and test again** for every HTTPS platform, not only UniFi.
- Fix — Switches and wireless controllers with a self-signed HTTPS certificate, such as the built-in one on Cisco Catalyst and Catalyst 9800, can be trusted by their SHA-256 fingerprint from the device page or while adding them.
- Fix — A switch that refuses the connection now says which port was refused instead of "Connection or TLS failure".
- Migrations — None. Next free 045.
- Checks — pytest: new `test_device_pins.py` (real TLS on loopback: untrusted fingerprint with no request sent, pinned poll carrying the bare login, changed certificate refused, refused port, SSH login, Catalyst 9800 fingerprint and pinned login, API trust flow and permissions) and the full root suite. Not run: Sam's switch, browser screenshots.
- Next — Sam trusts the certificate on the device page after upgrading. If the poll then says "HTTP 401/403", the RESTCONF account needs privilege 15.
- Watch — Connector-polled sites need the connector code update that ships this `drivers.py` (it is in `connector_runtime.MODULES`) before pins work there; an older connector would send `login;pin=…` as the username and get 401.

## 2026-12-19 · Claude · Windows site connector through Cloudflare Tunnel

- Branch `claude/windows-tunnel` · base `8003a76` (`codex/one-command` after PR #9) · tip is the commit adding this entry. Sam publishes Stratum at a Cloudflare-proxied name, which ends TLS at Cloudflare, so the Windows app (direct mutual TLS only) could not pair. Docker sites already had tunnel mode.
- API and data — In tunnel mode `site_install.commands()` now returns `app` = `https://HOST CODE.PIN` and `apps` with that one entry. `/connectors/downloads` and the MSI download no longer hide the MSI in tunnel mode.
- Windows app (MSI 0.5.0) — `site_pairing.read_code` reads an optional `https://` as transport `tunnel` (`Code.transport`); `transport_env()` sets `CONNECTOR_TRANSPORT` for one pairing or probe. `Setup.run(..., transport=)` pairs, probes and saves with it; `site_service.save(..., transport=None)` stores `"transport"` in `connection.json` (None keeps the current one) and `work()` exports it for the service. `site_menu.apply` takes `transport=` after `settings`, so existing positional callers are unchanged. The bare-code error now says to paste the whole setup code.
- Feature — The Windows site connector pairs and runs through Cloudflare Tunnel: paste the setup code that starts with https://.
- Feature — `./stratumctl set-tunnel HOST --own-cloudflared` switches connectors to the tunnel when your own cloudflared already publishes Stratum.
- Migrations — None. Next free 045.
- stratumctl — `set-tunnel HOST --own-cloudflared` (`tunnel_own`): no token, no `tunnel` profile; sets the connector tunnel settings and probes `/stratum/connector/v1` (any 4xx means it reached Stratum). Sam runs cloudflared on another machine.
- Checks — pytest: new `test_tunnel_with_own_cloudflared`, `test_windows_app_pairs_and_connects_through_tunnel` (guided setup through a TLS-terminating front end on loopback, then the connector reaches "connected"), setup-code parsing, downloads in tunnel mode. MSI build: see the `windows-connector.yml` run on this branch in the PR. Not run: a live Cloudflare account or the Windows GUI.
- Next — After the Windows run passes, commit its MSI at the repo root and update the SHA-256 in `test_connectors.py` and `docs/windows-connector.md`. The app cannot send a Cloudflare Access service token yet; docs ask for a Bypass on `/stratum/`.
- Watch — Cloudflare WAF or Bot Fight Mode on `/stratum/` blocks both the app and Docker sites.

## 2026-12-19 · Claude · Reach the connector hub at a public name as well as the LAN address

- Branch `claude/connector-public-hub` · base `0469cac` (`codex/one-command` after PR #5) · tip is the commit adding this entry. Sam's hub was set to the server's LAN IP (10.10.10.254), the Windows app was given the public name and the bare one-time code, and it refused the code.
- API and data — `CONNECTOR_ALIASES` (comma-separated, Compose passes it to every service): `connector_pki.aliases()`; the hub certificate SAN is `CONNECTOR_HOST` plus the aliases and is reissued when they change. `site_install.commands()` adds `apps` [{host, code}] for each name; `app` is unchanged.
- Console — Windows app tab: "Where is the site computer?" picks the name when there are several; a private-only hub says so. The bare one-time code is hidden behind "Manual install with your own certificates" whenever a setup code exists.
- stratumctl — `set-hub ADDRESS [ALSO...]` writes the aliases, reverts both on failure and warns when a name resolves to Cloudflare's published ranges or does not resolve. `setup` asks for a public name when the hub only has a private address.
- Feature — Connectors can reach the hub at a public name and at the server's LAN address, and the Windows app tab shows the right setup code for each.
- Fix — The Connectors dialog no longer shows the bare one-time code next to the Windows app setup code.
- Migrations — None. Next free 045.
- Checks — pytest (new alias, set-hub and Cloudflare-range tests). Docker lab: `set-hub hub.example.net 192.0.2.2` issued a SAN with both, and `windows/site_pairing` paired over the real hub at both names; the bare code was refused as expected. Browser check of the dialog. Not run: Sam's router, DNS or the Windows app GUI.
- Next — Codex: the Windows app could explain "paste the whole setup code" more plainly than "older pairing code" in the next MSI build. Chart and HA compose files do not pass `CONNECTOR_ALIASES` yet.
- Watch — A Cloudflare-proxied name cannot carry the hub's mutual TLS; the docs and `set-hub` say so.

## 2026-12-19 · Claude · Pair connectors, add networks and update without editing the server

- Branch `claude/connector-setup-updates` (PR #5) · base `aa2cbc8` · tip is the commit adding this entry. Reproduced on a Docker lab install built from `aa2cbc8`: the dialog hands out a raw code (which the Windows app rejects as "an older pairing code") whenever the hub is not ready, and `stratumctl upgrade` fails at "could not read Username" for the private repo without a terminal prompt.
- API and data — `drivers.server_networks()` = `MANAGEMENT_CIDRS` ∪ `/state/management-networks` (cached by mtime); `drivers.permitted()` uses it on central services, so API, worker and hub agree. Connectors never have the file. `tenancy.check_networks(..., user)` lets a platform administrator's organization or site network outside the server list through and appends it (`allow_networks`, audited); others get the plain-words message. Refuses /0–/7, loopback, link-local, multicast and reserved. The hub updates `hub_status.updated` every 30 s; `setup.hub` is now ready, manual (operator certs), starting (tunnel), down (no beat for 90 s) or off.
- Console — Site › Connectors: two steps (site network with inline save, hub) and the name/code form only when both are done.
- stratumctl — `upgrade` asks for a read-only token when `git ls-remote` fails (terminal) or says to run `updates on`, then fetches with prompts off. `set-hub` refuses a busy TCP 443, reverts `CONNECTOR_HOST` when the hub fails to start, and waits for `site_install.enabled()`. `setup` restarts a stopped hub, and its network question is optional. `doctor` only warns about an empty `MANAGEMENT_CIDRS` outside HA and fleet.
- Feature — Add a site's management network in Stratum without editing the server; it is allowed on the server as you save it.
- Feature — The site Connectors dialog says when the connector hub is not running and only offers a setup code the Windows app accepts.
- Fix — Upgrades from a private repository ask once for a read-only token instead of failing on a username prompt.
- Migrations — None. Next free 045.
- Checks — Full pytest; new tests in test_connector_setup.py and test_deploy.py. Real Docker lab (lab compose, bundled PostgreSQL): hub ready, down after stop, `set-hub` restarts it to ready; a site network saved with empty `MANAGEMENT_CIDRS` is allowed and seen by worker and hub; `/connectors` returns the Windows app token. Not run: the updater image (sandbox cannot reach the Alpine mirror), a real GitHub token, the Windows app itself.
- Next — Codex: HA and fleet installs still read only `MANAGEMENT_CIDRS` on hosts that do not share `/state`; consider moving console-added networks to a table if HA needs them. A Settings view to remove console-added networks is not built (remove lines from the file today).
- Watch — The first `upgrade` onto this branch runs the old script, so run `./stratumctl setup` once afterwards.

## 2026-12-19 · Claude · Guide the first site connector and turn on in-app updates from the server

- Branch `claude/connector-setup-updates` · base `aa2cbc8` (`codex/one-command`, what sam's server runs) · tip is the commit adding this entry.
- API and data — GET `/connectors?site=` adds `setup` {server_networks, organization_networks, hub: ready|starting|off}. Saving a site as a platform administrator with a network inside `MANAGEMENT_CIDRS` but outside the organization's ranges now extends the organization's networks (same `check_networks` rules, audited "extend organization networks") instead of a 422. "Network outside MANAGEMENT_CIDRS" now names the network, the server's ranges and the `stratumctl set-networks` command. Console: Site › Connectors shows a three-step readiness list (server networks, site network with inline Save, hub) instead of the dead-end "Edit this site" text; the button reads "Create setup code" when the hub runs its CA. Settings › Updates no longer says "up to date" when the updater is off and explains GitHub credential failures.
- stratumctl — New `set-networks CIDRS`, `updates on|off|forget-token` and `setup`. `updates on` asks once for a read-only fine-grained token when `git ls-remote` fails, verifies it and stores it in `.git/stratum-credentials` (0600) via a repo-local `credential.helper store`, so both the updater container and `upgrade` fetch without prompts. Works on `--lab` installs. `upgrade` runs `setup` at the end in a terminal (skipped with `--yes`, HA and fleet).
- Feature — Site connectors list what pairing still needs and let you set the site's network right in the dialog, then create the setup code for the Windows app.
- Feature — Turn on the in-app Update now button for a private repository with one server command, and finish missing setup at the end of an upgrade.
- Fix — Saving a network the server does not allow now says so in plain words, with the networks it allows and the command to allow it, instead of "Network outside MANAGEMENT_CIDRS".
- Migrations — None. Next free 045.
- Checks — New test_connector_setup.py (3) and two stratumctl sandbox tests in test_deploy.py. Full pytest, Ruff and node --check listed in the PR. Not run on a real Ubuntu host or with a real GitHub token.
- Next — Codex: please check `store_git_token` against the HA/fleet paths (they are refused today) and consider the same credential for `install.sh` clones.
- Watch — The token sits on the server inside `.git`, readable by the checkout owner (root for /opt/stratum). Use a read-only, single-repository token.
