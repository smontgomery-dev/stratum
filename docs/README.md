# Documentation index

One line per guide. Screenshots (`*.png`) in this folder are referenced from these guides and from the root README. Agents: see [agents/NEXT.md](agents/NEXT.md) for the current work queue.

## Install and run
- [install.md](install.md) — one-command install of the main instance and remote sites.
- [fleet.md](fleet.md) — Docker fleet deployment, sizing, retention and sustained load.
- [ha.md](ha.md) — two-host failover, cluster health and remaining single points of failure.
- [database.md](database.md) — external PostgreSQL on a Patroni cluster behind a FortiGate virtual server, `install-database.sh`, moving onto it and the onboard fallback.
- [updates.md](updates.md) — in-app updates and rollback from Settings.
- [cloudflare-tunnel.md](cloudflare-tunnel.md) — publishing through Cloudflare Tunnel.
- [security.md](security.md) — security model, internet exposure review and the December 2026 audits.
- [protocols.md](protocols.md) — every protocol, port, cryptographic choice and dependency used by the hub and Stratum Relays.
- [sso.md](sso.md) — Single sign-on: Microsoft 365, Duo, Okta, Google Workspace or any SAML 2.0 / OpenID Connect provider.
- [audit-log.md](audit-log.md) — Audit log: search and export who did what, from where, with values before and after.
- [getting-started.md](getting-started.md) — Overview › Getting started: the setup guide for an organization's administrators.
- [administration.md](administration.md) — organizations, sites, accounts and device onboarding.
- [read-api.md](read-api.md) — read-only API tokens, `/api/v1/summary`, status webhooks and reaching Stratum from the LAN (schema: [api-v1.openapi.json](api-v1.openapi.json), checked by test_read_api).

## Stratum Relays
- [connectors.md](connectors.md) — outbound Stratum Relays, pairing and redundancy.
- [plugins.md](plugins.md) — Relays › Plugins: features added to Stratum Relays per organization or site.
- [relay-web-page.md](relay-web-page.md) — the page a Stratum Relay serves to its own site on TCP 447, and its two sign-ins.
- [connector-box.md](connector-box.md) — a mini PC at a client's site: hands-off setup with a claim code, disk encryption, tamper alerts and what is kept on it.
- [connector-security.md](connector-security.md) — how Stratum Relays authenticate, the protocols and dependencies they use, and the security review.
- [windows-connector.md](windows-connector.md) — the Windows MSI Stratum Relay.

## Devices and platforms
- [drivers.md](drivers.md) — platform drivers and capabilities (checked by test_registry).
- [compatibility-matrix.md](compatibility-matrix.md) — tested OS releases and what still needs a lab.
- [aruba.md](aruba.md) — HPE Aruba AOS-CX and AOS-S.
- [cisco-business.md](cisco-business.md) — Cisco Business 250 and 350 over SSH, and the 220 series over SNMP.
- [snmp-switches.md](snmp-switches.md) — any switch polled over SNMPv3 from standard MIBs, next to the vendor APIs.
- [unifi.md](unifi.md) — Ubiquiti UniFi consoles.
- [meraki.md](meraki.md) — Cisco Meraki: one setup for a single MX or a whole stack: an API key, the sites, then syslog and SNMP set up by Stratum, which also renews its own key and password.
- [switch-face.md](switch-face.md) — how the switch face is drawn per model, and how to add a model.
- [discovery.md](discovery.md) — passive discovery, switch settings and scans.

## Monitoring
- [monitoring.md](monitoring.md) — issues and top talkers.
- [timeline.md](timeline.md) — Overview › Timeline: every configuration change, restart, outage and alert at a site, and what changed just before something broke.
- [incidents.md](incidents.md) — Overview › Incidents: alarms that belong together as one incident per site, why they are together, status, notes and one alert per incident.
- [history.md](history.md) — Overview › History: ports, devices and clients over months and years, and how long every kind of history is kept.
- [capacity.md](capacity.md) — Overview › Capacity: when uplinks, PoE budgets and DHCP ranges run out.
- [reports.md](reports.md) — Overview › Reports: a weekly PDF per organization about uptime, capacity and risks, by email.
- [animated-visuals.md](animated-visuals.md) — Sign-in scenes, loading mark, 3D network diagram, replay of the busiest ports, and how they stay smooth.
- [site-documentation.md](site-documentation.md) — Site settings › Site documentation: one PDF of a site with its diagram, devices, cables, VLANs, IP ranges and ports, without secrets.
- [site-map.md](site-map.md) — Network-wide: site map with health, where sites are placed, and each site's WAN address and connection stability.
- [internet.md](internet.md) — Network › Internet and Overview › Outages: pings every second, uptime, jitter, loss, the provider, and power, internet and weather outages around each site.
- [troubleshooting.md](troubleshooting.md) — Troubleshooting › Speed test: download, upload and latency of a site's internet connection, run by its Stratum Relay.
- [syslog.md](syslog.md) — syslog and SNMPv3 traps.
- [authentication.md](authentication.md) — Authentication: who is signed in where (802.1X, MAC sign-ins, RADIUS accounting), why sign-ins fail, the RADIUS log, user timelines, RADIUS server health and certificate expiry, with setup per RADIUS server.
- [firewall-config.md](firewall-config.md) — change a firewall from Stratum, and open its own web page through it.
- [firewall-rules.md](firewall-rules.md) — Firewall rules: unused, hidden and too open FortiGate policies.
- [segmentation.md](segmentation.md) — Segmentation: whether guest, camera and phone networks can reach servers, and the rules that close the gaps.
- [quarantine-network.md](quarantine-network.md) — Quarantine network: the VLAN, network and policies Stratum adds to a firewall and the switches of a site, and what keeps the network online.
- [site-to-site-vpn.md](site-to-site-vpn.md) — Site-to-site VPN: an IPsec tunnel between two firewalls with one button, what is added, and how it is taken back.
- [client-vpn.md](client-vpn.md) — Client VPN: who is connected to Palo Alto, FortiGate, Cisco, Check Point and WatchGuard remote access VPN, the history, and the setup per vendor.
- [flow-analysis.md](flow-analysis.md) — Overview › Flow analysis: top talkers, applications and conversations per interface from NetFlow, IPFIX and sFlow, with setup per vendor.
- [synthetic-monitoring.md](synthetic-monitoring.md) — Overview › Synthetic monitoring: DNS, web, SaaS and call quality checks run from each site by its Stratum Relay.
- [connector-traffic.md](connector-traffic.md) — which site and Stratum Relay send the hub the most.
- [application-logos.md](application-logos.md) — the bundled application logo set, its sources and licences.
- [lifecycle.md](lifecycle.md) — Administration → Lifecycle: vendor end of support, warranties, support contracts, CSV import and alerts.
- [search.md](search.md) — Network → Search and Ctrl+K: where a MAC, IP address, host name or VLAN is and was, at every site.
- [notes.md](notes.md) — notes on sites, devices, ports, access points, VLANs and clients, and Operations → Notes.
- [ipam.md](ipam.md) — Network → IP addresses: subnets, DHCP scope use, address conflicts and their alerts.
- [wifi-health.md](wifi-health.md) — Wireless › Wi-Fi health: why a client's Wi-Fi is bad, the limits, and what each controller reports.
- [client-profiles.md](client-profiles.md) — Network › Clients, click a client: vendor from the MAC address, every IP address and user of a device, where it has been, its sign-ins, traffic and findings.
- [auto-quarantine.md](auto-quarantine.md) — Clients recommended for quarantine on Monitoring, Alerts and the phone, why, and letting Stratum act by itself.
- [client-quarantine.md](client-quarantine.md) — Quarantine a client from its profile: move it to an isolated VLAN, shut its port, or block it on the controller or at the firewall, with a timer, release and alerts.
- [service-accounts.md](service-accounts.md) — Configuration › Device logins: the account Stratum makes for itself on a device, and its new password every 15 days
- [credential-rotation.md](credential-rotation.md) — Configuration › Device logins: change the login or the SNMP user on many switches, how each platform is kept from locking you out, and what to do when one switch needs you.
- [dhcp-dns-agent.md](dhcp-dns-agent.md) — DHCP/DNS agent (Stratum Relay MSI role, pushes to the on-site Stratum Relay), client IPs, names and device types, and the client drill-down.
- [logging.md](logging.md) — structured logging and the event catalog (checked by test_log_destinations).
- [recommendations.md](recommendations.md) — rules engine and optional AI review (checked by test_recommendations).
- [local-ai.md](local-ai.md) — one shared private AI server (Ollama, OpenAI-compatible, Open WebUI) with per-site opt-in, incident and capacity briefs.

## Changes and wizards
- [system-backups.md](system-backups.md) — backups of Stratum itself: encrypted copies off the server, the restore check, bringing Stratum back on a new server.
- [config-backups.md](config-backups.md) — configuration backups: schedules by site, versions, comparison, restore plans.
- [compliance.md](compliance.md) — baselines for configurations, drift, exceptions and alerts.
- [cable-health.md](cable-health.md) — Troubleshooting › Cables and optics: ports with damaged frames, wrong speeds or weakening light, the rules and what each platform reports.
- [ping-test.md](ping-test.md) — ping a device from a Stratum Relay, or trace the way to it, and read the result.
- [site-scanning.md](site-scanning.md) — exposure scan: what a site has open to the internet, devices and weak spots on its network, new devices, schedule and alerts.
- [packet-capture.md](packet-capture.md) — capture packets on a Stratum Relay's network card or a Catalyst port and download the pcap.
- [intrusion-detection.md](intrusion-detection.md) — detection rules on what a firewall sends, its logs or a copy of the traffic, encrypted or not: findings in plain words, alerts, and whether anything arrives.
- [detection-test.md](detection-test.md) — Try the whole chain from the firewall's log to an alert, and what each page needs.
- [dns-lookups.md](dns-lookups.md) — Security › DNS lookups: which client asked the Windows DNS server for which name, and names on a threat list.
- [decoys.md](decoys.md) — Stratum Deception, a plugin: a fake file share, sign-in page and Telnet beside a site's Stratum Relay that nobody has a reason to touch, what a contact means and why it is no way in.
- [call-quality.md](call-quality.md) — Troubleshooting › Call quality: which voice and video calls were bad, and whether the Wi-Fi, a switch or the internet caused it.
- [intake.md](intake.md) — the plugin Stratum Intake: everything that reads a copy of a site's traffic (port mirror), what works without it, and what an update does.
- [decrypted-traffic.md](decrypted-traffic.md) — read the decrypted traffic mirror of a FortiGate or Palo Alto: sites, clients and findings, never contents.
- [device-testing.md](device-testing.md) — test Stratum against a real device, what is kept, the lab checklist and replaying captures.
- [operations.md](operations.md) — wizards, backups, alerts, firmware, templates, command helper.
- [changeguard.md](changeguard.md) — Stratum ChangeGuard timed rollback and BGP peering.
- [routing.md](routing.md) — routing views and switch access.
- [vpc.md](vpc.md) — guided Nexus vPC setup.
- [vxlan.md](vxlan.md) — VXLAN fabric: tunnels, EVPN neighbors, networks and tenants of Nexus switches, what does not fit together, and adding networks and tenants to several switches.
- [acls.md](acls.md) — vendor-neutral access lists.
- [security-overview.md](security-overview.md) — Security → Overview: what needs a look, what found nothing and what cannot see anything yet, the marks in the menu, and dismissing alerts.
- [suspicious-clients.md](suspicious-clients.md) — access ports and wired clients that behave oddly (replugs, many MACs, spoofing, security violations), with an optional AI review.
- [unusual-behavior.md](unusual-behavior.md) — what is normal for each device, learned from firewall logs and flow records, and alerts when a device uploads far more or contacts far more others than ever before.
- [dhcp-arp.md](dhcp-arp.md) — Security → DHCP and ARP: rogue DHCP servers, devices that answer for a gateway or another client, what is needed to see them, and alerts.
- [cves.md](cves.md) — CVEs matched to switch and firewall releases (NVD, CISA KEV, EPSS, optional Cisco PSIRT) with patching plans.
- [hyper-v.md](hyper-v.md) — Microsoft Hyper-V under Network › Virtual hosts: preparing the host for WinRM, virtual switches, VLANs, virtual machines and the traffic of every adapter.
- [proxmox.md](proxmox.md) — Proxmox VE under Network › Virtual hosts: bridges, VLANs, SDN, virtual machines, containers and the traffic of every adapter.
- [esxi.md](esxi.md) — VMware ESXi under Network › Virtual hosts: virtual switches, virtual machines and the traffic of every vNIC, read from each host.
- [ups.md](ups.md) — Network › UPS power: UPS units read over SNMP (UPS-MIB, APC PowerNet-MIB), with issues and automation triggers.
- [signing-in.md](signing-in.md) — Stay signed in on a device, passkeys, and what to do about a lost phone.
- [mobile-app.md](mobile-app.md) — Phone app at `/app`: push alerts, acknowledge, mute a device and bounce a port.
- [offline.md](offline.md) — Mark offline on a device page: ignore a device without removing it.
- [alert-channels.md](alert-channels.md) — Alerts: Teams, Slack, PagerDuty and signed webhooks, and maintenance windows that mute alerts.
- [email-alerts.md](email-alerts.md) — Alerts › Email delivery: alert and automation email from each organization's Google Workspace or Microsoft 365 mailbox over OAuth, with per-site mailboxes and recipients.
- [threat-intel.md](threat-intel.md) — Security › Threat intelligence: 36 public lists of bad addresses, domains, web addresses, files and TLS fingerprints, their terms, how they are kept and matched, and the directory of every source that was reviewed.
- [flare.md](flare.md) — Stratum Flare, a plugin: an address that scans or attacks one firewall is known to every firewall, what counts, what is never listed and which makes can read the list.
- [dns-blocking.md](dns-blocking.md) — DNS blocking: a Stratum Relay answers the site's DNS without the names on the threat lists, how to send clients there, and what happens when it is away.
- [firewall-feeds.md](firewall-feeds.md) — Lists for your firewalls: a Stratum Relay offers the threat lists to FortiGate, Palo Alto and other firewalls on the site's own network.
- [lookalike-domains.md](lookalike-domains.md) — Lookalike domains: names in the public certificate records that imitate a client's domain.
- [port-security.md](port-security.md) — port security (reading, adding and removing allowed MACs) and interface descriptions.
- [replace-switch.md](replace-switch.md) — replace a failed switch: VLANs and ports back from the last backup, and a check of every link.
- [approvals.md](approvals.md) — Configuration › Approvals: a second administrator signs off port and configuration changes.
- [switch-config.md](switch-config.md) — configure one switch from the console: VLANs, IP interfaces, routes, port-channels, spanning tree and access lists.
- [wireless-config.md](wireless-config.md) — configure the Wi-Fi of a Catalyst 9800: networks, tags, profiles, access points and radios.
- [vrfs.md](vrfs.md) — see a switch's VRFs and add one, per platform.
- [what-if.md](what-if.md) — the Change impact tab: services, networks, ports, downstream devices and clients a change can affect, shown before it is sent.
- [safe-undo.md](safe-undo.md) — the switch puts a change back by itself when it cut Stratum off: which switches, what it needs, limits.
- [port-config.md](port-config.md) — configure a switch port from the console: mode, VLANs, description, shut down and more, with review and read-back.
- [fortinet.md](fortinet.md) — FortiSwitches and FortiAPs managed by a FortiGate: setup, port configuration and VLANs.
- [save-config.md](save-config.md) — save a switch's running configuration to startup from its device page.
- [scheduled-tasks.md](scheduled-tasks.md) — scheduled restarts at site local time, and Catalyst 9000 software updates staged ahead of the window.
- [firmware-rollouts.md](firmware-rollouts.md) — upgrade the Catalyst 9000 switches of a site in waves, with checks, a way back and rollback.

## Agents
- [agents/NEXT.md](agents/NEXT.md) — current state and ordered work queue.
- [agents/CHANGELOG-AGENTS-archive.md](agents/CHANGELOG-AGENTS-archive.md) — older shared log entries (search, do not read in full).
- [agents/archive/](agents/archive/) — superseded handoffs and plans.
