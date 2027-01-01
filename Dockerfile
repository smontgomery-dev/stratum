# The digest names the exact image. Take the newest one of the same tag now and then:
# it carries the operating system's fixes, and servers get it with the next update.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /srv
COPY redundancy.py ha_setup.py ./
COPY requirements.lock requirements-connector.txt ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock && useradd -u 10001 -m stratum && mkdir /state /run/stratum-db && chown stratum /state /run/stratum-db
COPY changeguard.py guard_worker.py guard_device.py guard_remote.py wizard_commands.py wizard_reference.py connector_address.py ./
COPY compliance.py compliance_checks.py compliance.js firmware.py alerts.py alert_channels.py maintenance.py read_api.py backups.py config_reader.py config_save.py port_config.py vrfs.py switch_config.py wireless_config.py wirelesssetup.js approvals.py approvals.js credential_rotation.py rotation.js service_accounts.py service_accounts.js unifi_members.py unifi_actions.py meraki.py fortinet.py platforms.py acl.py ./
COPY workflows.js alerts.js config_backups.js config_restore.py audit_log.js audit_log.py workflows.css workflows.py commands.js ./
COPY client_identity.py client_profile.py mac_vendors.py mac_vendors.tsv.gz ipam.py ipam.js lan_threats.py lan_threats.js lan_box.py lan_switches.py lan_watch.py security_overview.js security_alerts.py sensor.js connector_features.js connector_self.js link_health.py cables.js fabric.py fabric.js wifi_health.py wifi_health.js quarantine.py quarantine.js auto_quarantine.py auto_quarantine.js quarantine_network.js quarantine_network.py quarantine_network_side.py quarantine_network_fortigate.py quarantine_network_watchguard.py netsearch.py netsearch.js impact.py impact_scope.py impact.js capacity.py capacity.js timeline.py timeline.js incidents.py incidents.js notes.py notes.js dhcp_role.py events.py log_destinations.py syslog_intake.py syslog.js firewall_logs.py hub_traffic.py traffic_forecast.py traffic.js connectors.js firewall.js site_receiver.py snmp_trap.py offboard.py offline.py offboard.js replacement.py replacement.js ./
COPY api.py serve.py db.py dbfailover.py fleet_init.py ha.py security.py signin.py sso.py cf_access.py administrators.py profile_pictures.py onboarding.py access_setup.js administrators.js onboarding.js sso.js poll.py drivers.py wireless.py tenancy.py issues.py talkers.py syslog_events.py issues.js *.sql index.html style.css appearance.css appearance.js releases.js platforms.js app.js stratum.png stratum.svg navigation.png wizards.png security.png fabric.svg ./
COPY recommendations.py lifecycle.py assets.py assets.js ai_review.py recommendations.js suspicious.py suspicious.js behavior.py behavior.js wireless_view.js app_icons.js app_logos.js firewall_vendors.js vpn.js ups.js virtual.js virtual.py history.js history.py setup_guide.js account.js signin.js setup_guide.py threat_intel.py threat_feeds.py threat_sources.py threat_feeds.js threat_directory.json public_suffix_list.dat.gz cves.js cves.png device_pages.py cluster.py ./
COPY automations.py automation_catalog.py automations.js automations.css mail.py ./
COPY lan_ai.py lan_provider.py local_ai.js local_ai.css vpn_tunnels.py vpn_clients.py vpnclients.js firewall_rules.py firewall_rules.js wan.py places.py places.tsv.gz sitemap.js wan.js map_data.js ./
COPY site_probe.py wan_quality.py isp.py provider_logo.py outages.py counties.json.gz utilities.json.gz internet.js outages.js ./
COPY wan_speed.py speedtests.py receiver_ports.py listeners.py log_spool.py box_health.py connector_health.py troubleshooting.js ./
COPY reports.py report_layout.py pdf.py site_documentation.py documentation_layout.py reports.js ./
COPY mobile.py web_push.py mobile.html mobile.js mobile.css mobile.webmanifest mobile_worker.js app-180.png app-192.png app-512.png app-maskable.png app-badge.png ./
COPY flow_collector.py flow_analysis.py flows.js intake.py decrypted.py decrypted.js dns_lookups.py dns_lookups.js dns_watch.py intrusion.py intrusion_words.py intrusion_logs.py port_mirror.py intrusion.js port_mirror.js ./
COPY device_capture.py device_tests.py device_tests.js ./
COPY packet_probe.py packet_captures.py packet_captures.js ./
COPY firewall_access.py firewall_ban.py firewall_config.py firewall_device.py firewall_tunnel.py firewall_web.py firewallsetup.js fortigate_setup.py firewall_setup.py firewall_makes.py add_firewall.js site_vpn.py site_vpn_side.py site_vpn_fortigate.py site_vpn_paloalto.py site_vpn_shells.py site_vpn_watchguard.py site_vpn_meraki.py site_vpn_opnsense.py site_vpn_sophos.py site_vpn.js watchguard_setup.py watchguard_setup.js ./
COPY unifi_config.py unifi_logs.py unifi_settings.py unifisetup.js ./
COPY synthetic_probe.py synthetics.py synthetics.js ./
COPY ping_probe.py pings.py pings.js ./
COPY call_quality.py call_quality.js ./
COPY feed_serve.py firewall_feeds.py firewall_feeds.js flare.py flare_link.py flare_hits.py flare_known.py flare_tries.py flare_watch.py flare_guard.py flare_report.py flare_setup.py flare_fortigate.py flare_paloalto.py flare_meraki.py flare_unifi.py flare.js lookalikes.py ct_names.py lookalikes.js ./
COPY dns_block.py dns_blocking.py dns_blocking.js ./
COPY plugins.py plugins.js decoy.py decoys.py decoys.js site_scan_probe.py site_scan_findings.py site_scans.py exposure.js segmentation.py segmentation.js ./
COPY unifi_hosted.py unifi_hosted.js meraki_networks.py meraki_networks.js meraki_reporting.py meraki_access.py ./
COPY radius_collector.py radius_logs.py radius_auth.py radius_journal.py radius.js ./
COPY vendor/ ./vendor/
COPY scenes.js diagram3d.js race.js motion.css ./
COPY connector_hub.py site_relay.py site_jobs.py site_trust.py connector_link.py connector_keys.py sealed.py site_box.py box_security.py box_kit.py box_image.py body_limit.py connectors.py connector_serial.py connector_stock.py connector_stock.js remote_results.py updates.py update_check.py migrate_database.py ./
COPY connector.py connector_runtime.py connector_release.py connector_updates.py connector_rollout.py connector_log.py connector_self.py connector_web.py connector_web.js connector_removal.py outer_update.py outer_version.py outer_linux.py outer_release.py ./
# What remote sites download from the hub (site_install.py).
COPY connector_pki.py site_install.py connector_enroll.py site_guard.py Dockerfile.connector compose.connector.yaml box-setup.sh box_guard.py box_screen.py box-user-data.yaml box-check.sh box-grub.cfg box-grub-virtual.cfg box-image.json.gz install-site.sh install-site.ps1 site-firewall.sh site-update.sh site-update.ps1 site-service.sh requirements-connector.lock ./
# Platform admin downloads. Only the connector guides pass .dockerignore.
COPY package_connector.py Stratum-Site-Connector-x64.msi Stratum-DHCP-DNS-Agent-x64.msi outer-windows.json outer-docker.json stratum-outer-docker.tar.gz outer-native.json stratum-outer-linux.tar.gz ./
COPY docs/ ./docs/
COPY connection_checks.py discovery_scans.py network.js enroll.js switch.js portconfig.js switchsetup.js operations.js diagram.js diagrams.py monitor.js settings.js signin_setup.js discovery.js siteclients.js clientdetail.js vlans.js schedules.js rollouts.js reboots.py software_updates.py firmware_rollouts.py routing.py gateway.py console_grants.py console_relay.py ./
COPY switch_models.js visuals.js ap.js vpc.js vpc.py vpc_worker.py inter.woff2 INTER-LICENSE.txt ./
ENV STATE=/state PYTHONDONTWRITEBYTECODE=1
USER 10001
# Behind Cloudflare Tunnel, security.py reads the client address from trusted proxies only.
# Dashboard on 8000, site connectors on 8001 (serve.py).
CMD ["python","serve.py"]
