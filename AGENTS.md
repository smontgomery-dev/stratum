# Working on Stratum (start here)

Stratum is a monitoring-first, multi-tenant network console (FastAPI + plain JS) with outbound site connectors. This file is the single entry point for every agent (Codex, ChatGPT, Claude). Read it fully, then read only what your task needs.

## 1. Pick up in three steps

```sh
git fetch origin                                  # needs history: use --depth=300 or more in shallow clones
git switch -c codex/<topic> origin/codex/release-candidate   # shared base; NEXT.md says if a newer branch applies
git config --local core.hooksPath .githooks       # once per clone (release-note hook)
python handoff.py --since <your-last-checkpoint>  # omit --since on first use
```

1. `handoff.py` prints the newest log entry on every unmerged branch, migration clashes and the next free migration number.
2. Open [docs/agents/NEXT.md](docs/agents/NEXT.md): current branch, test status, the ordered work queue and files that need coordination. **This is where to pick up.**
3. Read only the files and docs your task touches (use the map below and [docs/README.md](docs/README.md)).

## 2. Reading budget

| Read | When |
|---|---|
| This file, `docs/agents/NEXT.md` | Always |
| Top entry of `CHANGELOG-AGENTS.md` | Always (handoff.py prints it) |
| `FEATURE_STATUS.md` | Before claiming something is tested or done; search the row you need |
| `ARCHITECTURE.md` | Before changing tenancy, polling, encryption, ChangeGuard or the connector boundary |
| `ROADMAP.md` | When choosing new milestone work |
| `REQUIREMENTS.md` (43 KB) | Never in full. `grep -n` for the requirement you are implementing |
| `docs/agents/CHANGELOG-AGENTS-archive.md` (230 KB) | Never in full. `grep -n` for a file, migration or feature you touch |
| `docs/agents/archive/` | Superseded handoffs. Only for history |

## 3. Repository map

Everything runs from the repository root, and the layout is flat **on purpose**: the Dockerfile `COPY` lists, `.dockerignore` allow-list, signed connector bundles (`connector_release.py`, `package_connector.py`), `test_deploy.py` image checks and plain `import x` statements all assume root-level files. **Do not move code or assets into folders.** Add new modules at the root and add them to the Dockerfile (test_deploy fails otherwise).

| Area | Files |
|---|---|
| API and auth | `api.py` (all routes), `db.py` (engine, schema runner, admin CLI), `security.py`, `tenancy.py` (org/site scope, `log` and `changes` for the audit log), `audit_log.py` and `audit_log.js` (Administration › Audit log), `sso.py` |
| Polling and drivers | `poll.py` (worker), `drivers.py` (every vendor Monitor), `platforms.py` (registry; generates `platforms.js`), `config_reader.py`, `routing.py`, `wireless.py`, `remote_results.py` (connector result contract) |
| Real device tests | `device_tests.py` and `device_tests.js` (Administration › Device testing, lab checklist), `device_capture.py` (reads a device and removes private data at the site), `device_replay.py` (parsers against a capture), `docs/device-testing.md` |
| Packet capture | `packet_captures.py` and `packet_captures.js` (Troubleshooting › Packet capture), `packet_probe.py` (captures on a connector host or a Catalyst port, pcap files, and the `capture` service of `compose.connector.yaml`), `docs/packet-capture.md` |
| Intrusion detection | `intrusion.py` and `intrusion.js` (Security › Intrusion detection), the engine's side in `packet_probe.py` (`Engine`), service `ids` in `compose.connector.yaml`, `docs/intrusion-detection.md` |
| Decrypted traffic | `decrypted.py` and `decrypted.js` (Security › Decrypted traffic), the reader in `packet_probe.py` (`Observer`, `Mirror`), `docs/decrypted-traffic.md` |
| Change timeline | `timeline.py` (every source in one list, restarts, what changed in the hour before a problem) and `timeline.js` (Overview › Timeline), `docs/timeline.md` |
| Cables and optics | `link_health.py` (rules, history, API) and `cables.js` (Troubleshooting › Cables and optics), `drivers.LinkMonitor` and the `links` readers (error counters, duplex, light), `docs/cable-health.md` |
| Wi-Fi health | `wifi_health.py` (rules, verdicts, API; nothing stored) and `wifi_health.js` (Wireless › Wi-Fi health, and the card in a client's panels), `wireless.quality` and the client rows of each controller in `drivers.py`, `docs/wifi-health.md` |
| Ping test | `pings.py` and `pings.js` (Troubleshooting › Ping test), `ping_probe.py` (pings from the connector or the server), `docs/ping-test.md` |
| Inventory views | `device_pages.py`, `vpn_clients.py` and `vpnclients.js` (Network › Client VPN: connected users of every firewall vendor), `firewall_rules.py` and `firewall_rules.js` (Security › Firewall rules: FortiGate policies to clean up, read by `drivers.FortiRules`, `docs/firewall-rules.md`), `ipam.py` (subnets, DHCP scopes, address conflicts), `auto_quarantine.py` and `auto_quarantine.js` (clients recommended for quarantine, and acting without a person: every guard fails closed), `lan_threats.py` and `lan_threats.js` (Security › DHCP and ARP: rogue DHCP servers, ARP spoofing), `netsearch.py` and `netsearch.js` (Network › Search and Ctrl+K: where a client is and was), `notes.py` and `notes.js` (Operations › Notes, and notes on sites, devices, ports, access points, VLANs and clients), `client_profile.py` and `clientdetail.js` (Network › Clients, click a client: one device with its vendor, addresses, users, places, sign-ins and traffic), `quarantine.py` and `quarantine.js` (Security › Quarantine and the button in a client's profile: hold a client by VLAN, port or controller, and release it), `mac_vendors.py` and `mac_vendors.tsv.gz` (vendor of a MAC address from the IEEE registry), `assets.py` and `assets.js` (Administration › Lifecycle: hardware end of support, warranties, contracts; the vendor dates are in `lifecycle.py`), `issues.py`, `talkers.py`, `wan.py` (WAN links and history), `site_probe.py` and `wan_quality.py` (pings every second), `isp.py` and `provider_logo.py` (provider and its logo), `virtual.py` (ESXi, Proxmox VE and Hyper-V hosts, virtual machines and vNIC traffic), `history.py` and `history.js` (traffic and device figures per 5 minutes, hour and day, and how long all history is kept), `capacity.py` and `capacity.js` (Overview › Capacity: when uplinks, PoE budgets and DHCP ranges run out), `hub_traffic.py`, `traffic_forecast.py` and `traffic.js` (Administration › Connector traffic: what connectors send, and Projected: what a site will send), `reports.py`, `report_layout.py`, `pdf.py` and `reports.js` (weekly PDF per organization), `site_documentation.py` and `documentation_layout.py` (**Site documentation (PDF)** of one site, for sharing outside Stratum: every new field goes through `Cleaner` or `_fact`, button in `reports.js`), `flow_analysis.py` and `flows.js` (NetFlow and sFlow; `flow_collector.py` decodes at the connector), `radius_auth.py`, `radius_logs.py`, `radius_journal.py` and `radius.js` (Authentication: the RADIUS log, sessions, sign-ins, server health and certificates; `radius_collector.py` receives accounting and checks servers at the connector), `synthetics.py` and `synthetics.js` (synthetic monitoring; `synthetic_probe.py` runs the checks at the connector), `setup_guide.py` and `setup_guide.js` (Overview › Getting started), `outages.py` (outages by position), `speedtests.py` (speed tests; `wan_speed.py` measures, on the connector or server), `places.py` (site positions), `recommendations.py`, `ai_review.py`, `lifecycle.py`, `firmware.py`, `compliance.py` and `compliance_checks.py` (baselines and drift; the checks themselves), `alerts.py`, `alert_channels.py` (Teams, Slack, PagerDuty, webhooks), `maintenance.py` (windows that mute alerts), `backups.py` |
| Change workflows (writes are opt-in) | `impact.py`, `impact_scope.py` and `impact.js` (the Change impact tab in every dialog that changes a switch: what is disconnected, and the networks, services and ports affected), `approvals.py` and `approvals.js` (second administrator signs off), `credential_rotation.py` and `rotation.js` (Configuration › Switch passwords, the switch side is `drivers.login_job`), `workflows.py`, `wizard_commands.py`, `wizard_reference.py`, `changeguard.py`, `guard_worker.py`, `guard_device.py`, `guard_remote.py`, `site_guard.py`, `vpc.py`, `vpc_worker.py`, `acl.py`, `offboard.py`, `replacement.py` and `replacement.js` (**Replace** on a switch: ports back from the last backup, link check), `unifi_actions.py`, `vrfs.py` (list and add VRFs, `docs/vrfs.md`), `wireless_config.py` and `wirelesssetup.js` (**Configure** on a Catalyst 9800, off until allowed for it, the controller side is `drivers.wifi_job`, `docs/wireless-config.md`), `switch_config.py` and `switchsetup.js` (**Configure** on one switch, the switch side is `drivers.switch_job`, `docs/switch-config.md`), `firewall_access.py`, `firewall_config.py`, `firewall_device.py` and `firewallsetup.js` (**Configure** on one firewall, off until allowed for it), `firewall_web.py` and `firewall_tunnel.py` (a firewall's own web page through Stratum; `docs/firewall-config.md`) |
| FortiSwitch, FortiAP | `drivers.py` (`FortiFabric`, `FortiApi`, `_PortForti`), `fortinet.py`, `port_config.py`, `docs/fortinet.md` |
| Phone app | `mobile.py` (phones, delivery, acknowledge), `web_push.py` (Web Push encryption and VAPID), `mobile.html`, `mobile.js`, `mobile.css`, `mobile_worker.js`, `mobile.webmanifest`, `app-*.png`, `docs/mobile-app.md` |
| Firmware rollouts | `firmware_rollouts.py` (waves, checks, rollback), `software_updates.py` (steps per switch), `rollouts.js`, `docs/firmware-rollouts.md` |
| UniFi | `drivers.py` (UniFi section), `unifi_members.py`, `unifi_actions.py`, `unifi_hosted.py` and `unifi_hosted.js` (hosted or cloud controller: guided setup from Add device, sign-in, site matching; address contains `/`, polled by the hub only), `unifi_config.py` (every change, through the controller, never SSH; runs on hub and connector), `unifi_settings.py` and `unifisetup.js` (networks, Wi-Fi, the switch that allows changes), `unifi_lab.py` (simulator, tests only) |
| Meraki | `meraki.py` (Dashboard API client, request pacing, whole organization, members), `meraki_networks.py` and `meraki_networks.js` (guided setup from Add device: one key, match networks to sites, shared organization reads; address is `<api host>/<organization>/<network>`, polled by the hub only), `meraki_lab.py` (simulator, tests only) |
| Site connectors | `connectors.js` (Overview › Connectors: the list, `GET /connectors/overview`), `connector.py`, `connector_runtime.py`, `connector_link.py`, `connector_keys.py` (where the site key lives: TPM, Windows key storage or a file), `connector_hub.py`, `connectors.py`, `connector_enroll.py`, `connector_pki.py`, `connector_release.py`, `connector_updates.py`, `connector_address.py`, `site_install.py`, `site-firewall.sh`, `site_receiver.py`, `listeners.py` (what each connector receives and refuses), `snmp_trap.py`, `discovery_scans.py`, `connection_checks.py`, `gateway.py` (SSH) |
| Logging | `events.py` (event catalog, see docs/logging.md), `log_destinations.py`, `syslog_intake.py`, `syslog_events.py` |
| Deployment and HA | `Dockerfile*`, `serve.py` (dashboard port 8000, connector port 8001), `compose*.yaml`, `chart/`, `k8s.yaml`, `install*.sh`, `install*.ps1`, `stratumctl`, `updater.py`, `updates.py`, `update_check.py`, `system_backup.py`, `migrate_database.py`, `ha.py`, `ha_setup.py`, `cluster.py`, `fleet_init.py`, `ha-proxy.cfg` |
| Windows connector MSI | `windows/` (build, service, tray, firewall rules, verify scripts) |
| Console (browser) | `index.html`, `app.js` (scope, navigation, device detail), `monitor.js`, `operations.js` (health), `diagram.js` (network diagram), `switch.js`, `network.js`, `ap.js`, `vpc.js`, `clients.js`, `discovery.js`, `enroll.js`, `settings.js`, `issues.js`, `syslog.js`, `alerts.js`, `recommendations.js`, `sitemap.js` and `wan.js` (Network-wide map and internet connection), `troubleshooting.js` (speed test), `offboard.js`, `compliance.js`, `workflows.js`, `commands.js`, `visuals.js`, `appearance.js`, `sso.js`; `style.css`, `appearance.css`, `workflows.css`; `vendor/` (xterm); `demo.js` (offline demo only, not in the image) |
| Generated, do not edit by hand | `releases.js`, `CHANGELOG.md` (release hook), `platforms.js` (`python platforms.py --js`), `switch_models.js` (`python switch_models.py <devicetype-library clone>`), `map_data.js` and `places.tsv.gz` (`python map_data.py <folder>`), `mac_vendors.tsv.gz` (`python mac_vendors.py <oui-data index.json>`) |
| Database | `001.sql`–`044.sql` numbered migrations, append only |
| Tests | `conftest.py`, `test_*.py` (pytest); `tests/` (browser, switch face, image smoke, HA, fleet, connector labs; `tests/compat/`, `tests/fixtures/` sanitized device data) |
| Agent tooling | `handoff.py`, `release_notes.py`, `.githooks/` |
| Docs | `README.md` (install, dev checks), `docs/` (feature guides, see docs/README.md), `docs/agents/` (handoff and history) |

## 4. Rules

- Device writes other than port changes and the configure-mode console stay off unless an operator enables them (Settings › Device writes). Port changes (`port_config.py`) are on by default at the owner's request and can be turned off there; every one is read first, reviewed, read back and restored on a mismatch. Keep that pattern for any new write, and hold it for a second administrator through `approvals.py` (`required`, `ask`) when it changes configuration. Never test against production switches; use isolated databases, `httpx.MockTransport` and sanitized fixtures.
- Keep device commands fixed and verify each against the vendor's documentation for the release. New platforms add a Monitor in `drivers.py` with normalized results, explicit unavailable fields and sanitized fixtures, plus a `platforms.py` record.
- Never log secrets or store raw command responses. Never copy credentials, full configurations or raw device output into any log or doc.
- Append numbered SQL migrations only. Check the next free number with `handoff.py` across all branches before claiming one, and exercise both SQLite and PostgreSQL.
- Never push to `main`; Sam approves merges. Branch `codex/*` or `claude/*` from `codex/release-candidate`, the shared base, and merge back into it through a pull request.
- Before marking a milestone complete run the README development checks plus `docker compose config`, image smoke tests, `helm lint`, template validation and lab verification. Exact commands are in docs/agents/NEXT.md.

## 5. Shared change log and release notes

- `CHANGELOG-AGENTS.md` is the single shared record. With each commit, prepend one short dated entry: `## YYYY-MM-DD · <Codex|Claude> · <title>` with branch, base and tip, `API and data`, `Migrations`, `Checks` (run and skipped), `- Next —` for the receiving agent and `- Watch —` for overlaps, blockers or open questions. Keep it short; put detail in docs.
- When the work queue changes, update `docs/agents/NEXT.md` in the same commit so the next agent has one place to look.
- The live log holds entries for the current line of work. When it grows past roughly 25 KB, move older entries unchanged to the top of `docs/agents/CHANGELOG-AGENTS-archive.md`. Never rewrite historical entries.
- Public release notes come only from `- Feature — …` and `- Fix — …` lines in the newest entry. Keep credentials, internal details, test results and open questions out of them. The pre-commit hook generates `CHANGELOG.md` and `releases.js`; after each commit run `python release_notes.py --check` before pushing. If custom hooks exist, chain the tracked ones instead of replacing them. See README "Publishing an update".
