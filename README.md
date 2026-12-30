<img src="stratum.png" width="92" alt="">

# Stratum

For automatic failover, open **Settings → Stratum Continuity**. The [routed Docker preset](docs/ha.md#routed-networks-with-two-servers-and-a-small-witness) runs redundant load balancers and PostgreSQL on two servers with a small witness VM. A floating-IP option is available for shared subnets. The single-host install is unchanged.

For a fresh multi-site installation, see the [one-line Docker fleet deployment](docs/fleet.md) with bundled PostgreSQL, outbound Stratum Relays, polling controls and a 120-site load check.

Development preview that monitors switches and Cisco Catalyst 9800 wireless controllers and configures switch ports, across organizations and sites. No default accounts or simulated production inventory. See [administration and device onboarding](docs/administration.md), [status](FEATURE_STATUS.md), [architecture](ARCHITECTURE.md), [roadmap](ROADMAP.md) and [original scope](REQUIREMENTS.md). All guides are listed in the [documentation index](docs/README.md); agents start at [AGENTS.md](AGENTS.md).

**Upgrading existing installations** — on Docker Compose run `./stratumctl upgrade`, which does the following steps and rolls back on failure ([details](#upgrade-back-up-and-restore)). Otherwise back up the database and matching key, then stop all old workers and API replicas before applying migrations. Migration 003 rebuilds device and sample tables to support wireless controllers. Allow space for a second copy of both tables. Migration 004 adds encrypted AP reports. Migration 005 adds 24 hours of wireless client observations. Migration 006 adds vPC change records and per-peer reservations. Migration 007 adds normalized routing snapshots and console session reservations. Migration 008 adds short-lived switch connection checks. Update both the API and the polling worker. New AP and client links appear after the first successful collection with the updated worker. If upgrading from 001, existing administrators become platform administrators with access to every customer. Read the [upgrade guide](docs/administration.md) before onboarding customers.

## Operations

[Stratum ChangeGuard and routing](docs/changeguard.md) covers the optional deployment worker, 60-second rollback, supported Cisco platforms and BGP peering with a switch or upstream firewall. It does not run [through a Stratum Relay](docs/changeguard.md#remote-sites), because no switch password is kept at a site. See migrations 025–026. Run `python handoff.py` after fetching to review the newest agent notes and migration numbers.

[Syslog and SNMP traps](docs/syslog.md) are received by Stratum Relays and forwarded inside their encrypted link (migration 031); [logging](docs/logging.md) lists Stratum's own event types, the System log and log forwarding.

See [Wizards, backup history, alert delivery and discovery profiles](docs/operations.md) for the workflows, credential handling and supported reads in migrations 015–020. Upgrade workers and Stratum Relays together. Admins can compare backups, manage firmware targets and check site templates. Device writes remain disabled by default.

## Interface configuration

Open **Interfaces**, choose a switch and select **Configure** on a port. From **Devices**, select a socket and choose **VLAN settings**. The switch face and link history stay available. Where polling omits native VLAN, tagging or VNI information, verify the current running configuration before approval.

- **Access** sets the untagged VLAN. Use **Trunk** for a native (untagged) VLAN and a separate comma-separated list of tagged VLANs. Existing trunks add allowances and keep other VLANs. Blank native leaves the native VLAN unchanged. New trunks allow only the submitted VLANs. Check VLAN existence, management reachability, matching native VLANs and the peer configuration first.
- **VXLAN** attaches an access port or trunk to a VLAN mapped to an existing Layer 2 VNI on a Nexus EVPN leaf. The mapping affects the entire switch. The preflight expects enabled NV overlay, VLAN-based VN segments and an explicit individual member VNI on nve1. Use **Fabric wizard** for the separate manual build plan. Verify tenant and EVPN policy independently.
- **Review in Stratum ChangeGuard** uses workflow grants `port_vlan` (C9300 IOS XE 17.12 or N9K NX-OS 10.3) and `port_vxlan` (N9K NX-OS 10.3). Update the API, worker and Stratum Relays together. Writes remain off by default. Apply requires approval and [Stratum ChangeGuard setup](docs/changeguard.md), including an independently approved full candidate on Nexus. Confirm within 60 seconds or the device timer reverts. Manual console changes have no timer. Demo edits are temporary.

Command references include [Catalyst VLAN trunks](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/vlan/b_1712_vlan_9300_cg.pdf), [Nexus interfaces](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/interfaces/cisco-nexus-9000-nx-os-interfaces-configuration-guide-103x/b-cisco-nexus-9000-nx-os-interfaces-configuration-guide-93x_chapter_0100.html) and [Nexus VXLAN EVPN](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/vxlan/cisco-nexus-9000-series-nx-os-vxlan-configuration-guide-release-103x/m_configuring_vxlan_bgp_evpn.html).

## Security

**Security → Suspicious clients** flags access ports and wired clients that behave oddly: repeated unplugging, many MAC addresses on one port, one MAC on two ports, one IP answered by two MACs, MAC flapping and port security, DHCP snooping, ARP inspection or 802.1X violations. Your own AI server can review them (see [Suspicious clients](docs/suspicious-clients.md)). It also learns what each device usually does and flags what it never did before, such as a camera that uploads gigabytes or a PC that contacts a hundred others (see [Unusual behavior](docs/unusual-behavior.md)).

**Security → CVEs** matches each switch's release against NVD, CISA's known-exploited catalog and EPSS, then lists next steps and a patching plan per release with remediation steps (see [CVEs and patching plans](docs/cves.md)).

**Security → Port security** collects current lockouts and secure MAC counts across switches at the selected site. Filter by switch or status and open a port to inspect its allowed addresses with the appropriate permissions. Network-wide warnings and switch-face indicators remain visible.

**Security → ACLs** lets administrators select a switch and backup version, then search recognized rules. The view reads the encrypted, redacted backup through the same permissions and audit trail as version history. It recognizes common named and numbered CLI access lists and selected IOS XE native ACL structures. It does not infer effective policy, show live hit counters or apply changes. If there are no versions, schedule a capture in **Config backups**. An empty result can also indicate an unsupported configuration format.

## Port security and descriptions

Open a port from **Interfaces** or **Devices**. See [secure MACs and lockouts](docs/port-security.md) for supported releases, permissions and the description-only Stratum ChangeGuard workflow.

## What’s new

After sign-in, the [What's new dialog](docs/whats-new.png) shows the [release notes](CHANGELOG.md) for the installed build. Closing the dialog saves the acknowledgement on your account across browsers. If you skipped versions, it combines changes since your last acknowledgement. Choose **What’s new** in the sidebar to browse earlier versions. Wall displays and the offline demo skip the automatic dialog.

## Preview the console

Open `index.html` directly from a complete checkout and choose **Explore demo**. This mode runs offline, displays a **Simulation** badge and never contacts a device or the API. The sample data lives in `demo.js`, excluded from the container. For real monitoring, open the server URL using the instructions below.

[![Network overview with simulated switches and controllers](docs/overview.png)](docs/dashboard.png)

[Sign in](docs/signin.png) · [Switch details](docs/device.png) · [Port history](docs/port.png) · [Guided vPC setup](docs/vpc-setup.png) · [Client details](docs/client.png) · [Wireless](docs/wireless.png) · [Controller](docs/controller.png) · [Access points](docs/access-points.png) · [Sites](docs/sites.png) · [Organizations](docs/organizations.png) · [Mobile sign-in](docs/mobile-login.png) · [Mobile dashboard](docs/mobile-dashboard.png) · [Mobile inventory](docs/mobile-devices.png)

Select the **organization / site** names in the desktop header to open the [searchable switcher](docs/scope-sites.png). In the compact sidebar or mobile drawer, use the building and pin buttons. Search by organization, site or location. Choose **All sites** in it for detailed counts. The demo runs as a viewer.

Use the **Appearance** palette on the sign-in screen or in the header to preview and apply a theme. The picker lists them under Dark, Light and Automatic. Dark: Stratum dark, Midnight, Amethyst, Evergreen, Slate, Espresso, Graphite, Lagoon, Rosewood, Twilight and High contrast. Light: Light, Stratum light, Paper, [Navy & gold](docs/navy-gold.png), Sage, Sandstone, Lavender and Blush. **Match system** follows your operating system between Light and Stratum dark. The initial theme is Stratum dark. The browser remembers your choice across sessions and shares it with other tabs on the same server. Collapse a section by its heading or use **Toggle navigation** for an icon-only sidebar.

The address bar follows the console. Copy it to share the current organization, page, site, filters, sort order and open device or port. A link only opens data the signed-in account can already see. Back and Forward move between pages. Select anywhere on a table row to open its device, access point, interface or client. If a refresh fails, the heading shows how old the data is and the console retries after 30, 60 and then 120 seconds. It pauses while the browser is offline.

Use **Ctrl K** or **/** to search across devices and views. Filter the dashboard by site, select a status to inspect matching devices, or choose the connected port count to browse current interfaces. Select a device name for its last report and poll history.

Select an interface name or a numbered port to see [link history](docs/port.png). On mobile you can open the same view from [Interfaces](docs/mobile-interfaces.png) or [switch details](docs/mobile-detail.png). Search within a switch by interface, description, speed or VLAN and filter by link state. The switch face uses interface numbers. Known hardware profiles distinguish copper and optical banks. Generic layouts group reported ports by interface prefix. Logical interfaces stay in the table. The timeline compares link state, speed and VLAN by interface name across up to 100 polls. Green indicates connected, dark green indicates a 10 or 100 Mbps link, black indicates disconnected and gray indicates disabled. Dashed outlines indicate unreported sockets. Status colors follow [Cisco Meraki’s switch port guide](https://documentation.meraki.com/Switching/MS_-_Switches/Operate_and_Maintain/Monitoring_and_Reporting/Switch_Port_View) where the collector has supporting data. Timestamps show when a change was observed. Changes between polls can be missed.

An overdue poll turns stale after a 60-second grace period. Stale readings stay visible on the device but are excluded from current interface totals.

Polling activity groups recorded outcomes into 24 intervals over one hour, one day or seven days. The green line tracks successful polls. The yellow and red bars show partial results and errors. Use the chart button to switch to stacked bars. Hover over or focus an interval for counts. A failed poll indicates a collection failure and does not establish that a device is offline.

On narrow screens, inventory rows expand into labeled fields. Use **Sort by** to select a field and the arrow to reverse the order. The console bundles [Inter](https://fontsource.org/fonts/inter) under the [SIL Open Font License](INTER-LICENSE.txt) so typography works offline.

## Add a switch

Choose **Devices → Add switch**, select Cisco, Arista, Dell, HPE Aruba, Juniper or SONiC and confirm the platform. Stratum selects the corresponding polling driver. Enter the connection details. Choose **Test connection** to check the monitoring account with the assigned collector and preview the [model, serial number and software version](docs/switch-tested.png). The test does not enroll the switch. Review the site, identity and management address before adding it. Select **Add another switch at this site** to reuse the platform and site with fresh credentials. You can try this in the offline demo without credentials.

[Platform picker](docs/add-switch.png) · [Connection](docs/switch-connection.png) · [Review](docs/switch-review.png) · [Mobile](docs/mobile-add-switch.png) · [Supported profiles](docs/administration.md#platform-profiles)

## Find a wired client and watch traffic

Choose a site and open **Network diagram → Clients**. Search for a MAC such as `022a.1000.0501` in the Central DC demo. Select a result to inspect that port. **Clients** searches all switches and controllers in the selected scope. A forwarding entry can point to an uplink. Verify the downstream switch before assuming an endpoint plugs into that port.

To try [shared-port discovery](docs/port-discovery.png), choose **East DC → Devices → dc2-core-01 → Gi1/0/12**. The simulated phone advertises its identity. Select **Trace MAC** beside the second address to compare [same-site sightings](docs/mac-sightings.png) and open the other switchport.

Open **NOC dashboard → Customize** to choose a switch, pin up to six interfaces, name the board and hide panels. The board lists what needs attention first, then every device, then traffic. **Wall display** hides navigation and fits one screen. Bookmark the resulting URL on the signed-in display. Settings stay in that browser. Hover over a trend or use the arrow keys to read individual polls. See the [wall display](docs/noc-wall.png) and [diagram client search](docs/diagram-clients.png) in simulation.

The live collection preview targets Catalyst IOS XE 17.12. Back up state and key, apply migration 012 through normal startup and upgrade the API, worker, hub and site collectors together. [Collection, access and display setup](docs/administration.md#wired-clients-and-site-links) covers model requirements, coverage and limitations.

## Routing and switch access

Open **Network → Routing** or select **Devices → a switch → Routing**. Inspect routes and neighbors, compare the two latest snapshots and look up IPv4 or IPv6 destinations. Select a neighbor for its previous state and troubleshooting steps.

Select a switch or numbered port and choose **Configure** to prepare a Cisco command plan. **Remote console** opens the [inline terminal](docs/terminal.png) below the switch face. Choose **Connect** to start SSH with an explicit grant. Closing the terminal or the switch details ends the session. Manual changes have no automatic rollback. Routing collection and console access are separately disabled by default. See [setup, permissions and platform coverage](docs/routing.md).

[Routing](docs/routing.png) · [Neighbor details](docs/peer.png) · [Configure](docs/configure.png) · [Remote console](docs/terminal.png) · [Mobile routing](docs/mobile-routing.png)

## Guided vPC setup

Open **Network → vPC setup** as an administrator or use **Explore demo**. Choose two Nexus peers in the same site, set the domain and port-channel IDs, then choose two dedicated links on each switch. Verify the management keepalive path and [review both proposals](docs/vpc-review.png).

The default **Start rehearsal** action exercises a [60-second confirmation window](docs/vpc-timer.png) without sending switch commands. Confirm the rehearsal or choose **Roll back now**. When time runs out, the server discards the pending rehearsal even if the page is closed. The offline demo uses a local simulation.

The separate lab executor is disabled by default. It requires independently approved full configurations on both switches. See [vPC safeguards and limits](docs/vpc.md) before any lab work. Physical rollback is unverified.

## Wireless controllers and configured SSIDs

**Wireless → SSIDs** and the controller detail show configured networks, including idle and disabled profiles. Check the AP view separately for observed broadcasts. Missing permissions, old Stratum Relays and stale polls can make configuration unavailable. Upgrade Stratum Relays with the server. Names stay in encrypted per-device snapshots, gated by the same site and client permissions as AP details. Polls replace these snapshots and discard security settings.

- Cisco Catalyst 9800 uses the [IOS XE 17.12.1 WLAN configuration model](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-wireless-wlan-cfg.yang). Grant read access to the WLAN configuration list in addition to operational tables.
- Ubiquiti UniFi uses [Network 10.6.106 Integration API v1 WiFi broadcasts](https://developer.ui.com/network/v10.6.106/getwifibroadcastpage). Enter the site name or internal reference and a read-only API key.
- Aruba Mobility uses [ArubaOS 8.10 session authentication](https://www.arubanetworks.com/techdocs/ArubaOS-8.x-Books/810/ArubaOS-8.10.0.0-API-Guide.pdf) on trusted HTTPS 4343 and the [SSID profile object](https://developer.arubanetworks.com/aos8/reference/get_object-ssid-prof) at the local controller node `/mm/mynode`. This integration covers SSID configuration only. It does not enumerate Conductor subtrees, APs or clients.

### Cisco Catalyst 9800 wireless controllers

From the connected console, an administrator can choose **Wireless → Add controller**. Select the organization and site, enter the management IPv4 address and a read-only account, then choose **Save and poll**. The controller must expose the required RESTCONF resources over trusted HTTPS. See the [setup guide and release limits](docs/administration.md#cisco-catalyst-9800).

**Wireless → Controllers** shows joined AP and client counts. Select a controller to inspect AP join records and historical counts. **Access points** searches across controllers in the selected site. The dashboard counts controllers as devices. APs and wireless clients stay separate from switch port totals.

Select an AP name in **Wireless → Access points** or in the controller panel to see SSIDs, connected clients, signal strength and channel utilization by radio. Filter by SSID or search by hostname, IP, visible MAC or SSID. Viewers see masked MAC addresses. See [desktop](docs/access-point.png), [mobile](docs/mobile-access-point.png) and [data handling and limits](docs/administration.md#access-point-details).

Select a **connected client** for hostname, IP address, current AP, SSID and signal strength. Inspect the RSSI chart over 1, 6 or 24 hours using the pointer or arrow keys. Roaming history shows controller associations when available and falls back to AP changes observed in polls. History builds per controller after the upgrade. See [desktop](docs/client.png), [mobile](docs/mobile-client.png) and [collection details](docs/administration.md#wireless-client-details).

## Remote sites over TCP 443

**Windows x64** has a [separate MSI and configuration menu](docs/windows-connector.md). Install it at the remote site, point it to your hub hostname, test mutual TLS and choose **Save & connect**. The Windows service initiates every connection. The full installation never opens a connection to the service. See the [Windows configuration screen](docs/windows-connector.png).

Use **Sites → Stratum Relays** to pair a trusted remote collector with the full installation. The optional hub accepts outbound site connections over mutual TLS. The site service needs no inbound port or database access. It handles scheduled read-only monitoring and the Add switch connection test. Creating the first code pauses local collection for that site until it pairs or you restore its polling worker.

Administrators can open **Relays › All relays › Download** before creating a site: the installer (ISO) for a mini PC or a virtual machine, the line for Linux and the Windows installer. The Docker build files are under **Other files and checksums**. Tunnel deployments use Docker. [Downloading](docs/connectors.md#download-a-stratum-relay) leaves polling unchanged. The CLI equivalent for the ZIP is `python package_connector.py`. The central Compose profile and Helm hub are disabled by default. Upgrade all workers before assigning remote sites.

## Install with one command

### 4 GB test machine

On a fresh Ubuntu Server 24.04 host with sudo and internet access, paste this line for a small local lab. Plan for two virtual CPUs and a 24 GB disk.

```sh
sudo sh -ec 'apt-get update -qq; apt-get install -y --no-remove ca-certificates git; git clone --depth 1 https://github.com/smontgomery-dev/stratum.git /opt/stratum; exec /opt/stratum/install.sh --lab'
```

The repository is public, so no GitHub sign-in is needed. Leave the network list blank to explore without polling. Set the first administrator password when prompted.

The lab keeps PostgreSQL 17, limits polling to two concurrent devices and rotates container logs. The default listener is loopback. See [lab access and recovery](docs/install.md#lab-access-and-recovery) for SSH, resource limits and restart checks.

### Update an installed lab and allow remote access

For a standalone or lab server on a trusted network, run this on the Ubuntu host. The upgrade fetches the configured branch, takes a backup, rebuilds and checks health before the last step publishes the console.

```sh
cd /opt/stratum && sudo ./stratumctl upgrade && sudo ./stratumctl set-listen all
```

Open `http://SERVER-IP:8000` from another computer. The final step briefly recreates the API and saves the binding in `.env`. To return to localhost, run `cd /opt/stratum && sudo ./stratumctl set-listen local`.

**Network exposure** — `all` listens on every IPv4 interface. HTTP traffic, including passwords and session cookies, is unencrypted. Restrict access upstream. [Docker port publishing can bypass UFW](https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-and-ufw). Use the HTTPS tunnel or a TLS proxy for internet access.

### Standard installation

Paste this line into a fresh **Ubuntu Server 24.04** terminal with sudo and internet access. It installs the `main` branch into `/opt/stratum` and follows it for updates. The repository is public, so no GitHub token is needed.

```sh
sudo sh -ec 'apt-get update -qq; apt-get install -y --no-remove ca-certificates git; git clone --depth 1 https://github.com/smontgomery-dev/stratum.git /opt/stratum; exec /opt/stratum/install.sh'
```

The installer sets up Docker Engine, Compose, Buildx, Git and bundled PostgreSQL, generates private settings, waits for healthy services and prompts for the first administrator. Open http://127.0.0.1:8000 on the host.

If setup stops **after cloning**, resume with `sudo /opt/stratum/install.sh`. For upgrades use the procedure below. See the [install guide](docs/install.md) for options, the alternative private package and Windows. For two servers and a witness, use **Settings → Stratum Continuity** and the [HA guide](docs/ha.md).

## Upgrade, back up and restore

Run these from the install folder. Each command checks prerequisites first with `./stratumctl doctor`, which prints PASS, WARN or FAIL for Docker and Compose (2.40 or later recommended, required for the fleet and failover presets), disk, memory, ports, clock sync, `.env` permissions, required settings, Stratum Relay DNS and an external PostgreSQL's reachability and version. It exits non-zero on any failure.

    ./stratumctl upgrade                      # check, back up, update, build, migrate, verify
    ./stratumctl backup                       # database, key and connector identity, now
    ./stratumctl backup schedule on --keep 14 # every 24 hours (--every HOURS)
    ./stratumctl backup verify [NAME]         # restore into a throwaway database and check it
    ./stratumctl backup offsite s3|sftp|folder # encrypted copies outside this server, with a restore check
    ./stratumctl restore NAME                 # stop, restore, verify, restart
    ./stratumctl restore latest               # confirm the newest snapshot by name

Restore checks the selected files, installation key and migration compatibility before stopping the app. It keeps the selected name through the safety backup. Use `backup verify` for a full trial restore. The [Docker recovery checks](tests/compose_recovery.sh) exercise both SQLite and fleet PostgreSQL on disposable GitHub runners.

`upgrade` records the running images, stops Stratum (the database stays up), takes a backup and verifies it, fast-forwards the checkout to `STRATUM_UPDATE_BRANCH`, rebuilds and starts it so the API applies new migrations, then runs `update_check.py` and confirms no account, site, device or audit row was lost. If any step fails, it restores the backup and the previous code and images and starts them again. The previous images keep a `stratum-rollback` tag during the upgrade, because Docker's containerd image store deletes an image once a rebuild takes its name.

**Installations from before `./stratumctl upgrade`** (or after a `git pull` without upgrading): run `git pull`, then `./stratumctl upgrade`. It finds the commit whose migrations match the running database, records that release in the backup and rolls back to it if the upgrade fails.

`./stratumctl install` refuses to write new settings next to `stratum_data` or `stratum_pgdata` volumes left by an earlier installation, because a new password and key cannot open them. Put that installation's `.env` back, or remove the volumes to start over.

Backups go to `./backups` (`STRATUM_BACKUP_DIR`), one folder each, readable only by the folder's owner. Each holds the database (a SQLite copy or `pg_dump`), the vault key, the Stratum Relay CA, hub certificate and update signing key, the hub and SSH trust folders, the fleet database password and a copy of `.env`, with SHA-256 checksums and a manifest of the release, migrations and row counts. `backup verify` restores into a temporary SQLite file or a throwaway PostgreSQL container on an internal network, then compares migrations and row counts with the manifest and decrypts a stored credential with the backup's key. They hold every secret of the installation, so they leave the host only encrypted: `./stratumctl backup offsite` copies each scheduled backup to a bucket, an SFTP server or a mounted folder and test-restores the newest copy every week ([system-backups.md](docs/system-backups.md)).

**Restores and migrations.** A backup can only be restored onto the release whose migrations match it exactly. A backup taken before migration N is refused on a release that ships N, because the new code would run on an old schema, unless `--with-code` also moves the checkout back to the backup's release and rebuilds it. A backup with migrations the release does not have is refused until the code is upgraded. A restore is also refused when `STRATUM_KEY` in `.env` differs from the backup's key; `.env` is never changed for you. Host folders that already exist are left alone. Every restore first takes a `pre-restore` safety backup.

## Publish on the internet

Use `--tunnel stratum.example.net` (or `./stratumctl set-tunnel stratum.example.net`) to publish the console through [Cloudflare Tunnel](docs/cloudflare-tunnel.md) on https/443 without opening ports. Remote sites then pair and connect to the same hostname over a signed, end-to-end encrypted channel. Every account sets up two-step sign-in (an authenticator app) at its next sign-in. See the [security model](docs/security.md) for what protects an internet-facing install and what is still open.

## Local Compose
To set up Compose by hand instead, set MANAGEMENT_CIDRS in .env to a comma-separated list of approved IPv4 management networks in CIDR notation. An empty list blocks enrollment and polling. Start from this directory.

    docker compose up -d
    docker compose exec api python db.py operator admin

The second command prompts for at least 14 characters. It creates or resets a platform administrator, revoking existing sessions. The CLI also replaces any previous grants. Use Access in the console to create scoped organization or site accounts. Sign in at http://127.0.0.1:8000. The initial build needs dependency access. Import prebuilt images for offline use.

The default Compose stack publishes only to loopback and permits HTTP cookies locally. Before remote access place behind a TLS reverse proxy, set LOCAL_HTTP=0 and recreate both services. Restrict ingress to operators. Enforce upstream login limits. The process-local limit is shared across users. Never expose the development service directly. Protect the state volume containing both SQLite and the generated Fernet key. Separate the key before sensitive use by injecting the same STRATUM_KEY into both services via a secret manager. Generate once with python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" before enrollment. Changing keys without re-encryption prevents polling.

Upgrade with `./stratumctl upgrade` (see [Upgrade, back up and restore](#upgrade-back-up-and-restore)), or rebuild by hand with `docker compose up -d --build`. Platform administrators can instead update from **Settings → Updates** in the console with the opt-in updater service. It checks and backs up the database and key, confirms afterwards that no account, site, device or audit row was lost, and rolls back if any check fails. See the [update guide](docs/updates.md). For a proxy mount such as `/console/`, redirect the bare prefix to the trailing slash and forward the entire subtree to the API with the prefix removed. The browser resolves all assets and requests relative to the page.

## Nexus onboarding
Have the switch administrator check release-specific NX-API availability and enable HTTPS using the matching [Cisco programmability guide](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus3000/sw/programmability/7_x/b_Cisco_Nexus_3000_Series_NX-OS_Programmability_Guide_7x.pdf). Verify that the account can only read required operational data. Allow worker egress to approved switch IPs on TCP 443. The switch certificate must include the management IP as a subject alternative name. For private PKI mount a PEM CA bundle read-only into the worker and set NX_CA to its container path. Do not disable verification.

Use **Devices → Add switch → Cisco → Cisco Nexus** with a unique name, IPv4, site and switch account. Select the name to inspect ports and the last 100 polls. Poll now queues a read. The worker runs four loops with a 120-second default interval and a 25-second collection deadline. Samples are retained for seven days during active polling. Browser refresh is every 15 seconds. Online means the read requests succeeded. Partial means version worked but structured port data was unavailable. A poll error does not establish physical failure.

For queued or stale devices check docker compose logs worker and verify both processes share the database, key and allowlist. For HTTP errors verify NX-API access and permissions. For TLS errors check the CA chain, certificate dates and IP. For partial results compare the response with [Cisco interface examples](https://developer.cisco.com/docs/nx-api-cli-reference-for-the-cisco-nexus-7000-series-platform/interface-commands/). Collect redacted fixtures before adding a parser variant.

## Kubernetes and Helm preview
Build and load stratum:local on the cluster nodes or set image to a private registry tag. In a dedicated namespace provision a Secret named stratum containing DATABASE_URL (postgresql+psycopg:// with TLS verification and a dedicated database), STRATUM_KEY and MANAGEMENT_CIDRS. Both containers require these values. Never use the local SQLite fallback in Kubernetes. Allow database egress and mount required CA files. Apply k8s.yaml or install the chart, using one installation per namespace.

    kubectl apply -f k8s.yaml
    helm upgrade --install stratum ./chart --set image=REGISTRY/stratum:VERSION

Choose one deployment method. Create the account with kubectl exec -it deployment/stratum -c api -- python db.py operator admin. Route the internal service through an HTTPS ingress. Keep one replica until PostgreSQL concurrency, secret distribution and failover are validated. No HA guarantee. The manifests require runtime validation.

### Runtime settings

The API, poller and optional hub have read-only root filesystems and separate writable scratch volumes. The chart accepts non-secret settings under `runtime`. For example, to use an existing HTTPS proxy with WebSocket support and forward logs over TLS, add these values to a private values file.

```yaml
apiStateClaim: stratum-api-state
logTlsSecret: stratum-log-tls
runtime:
  CONNECTOR_TUNNEL: "1"
  CONNECTOR_HOST: console.example.net
  STRATUM_PUBLIC_URL: https://console.example.net
  STRATUM_LOG_FORMAT: json
  STRATUM_LOG_LEVEL: info
  STRATUM_LOG_FORWARD: tls://logs.example.net:6514
  STRATUM_LOG_FORWARD_CA: /logging-tls/ca.pem
```

Provision the claim before enabling the tunnel. Use one replica and a dedicated volume writable by UID 10001. The API keeps its Stratum Relay CA and keys there. Preserve it across upgrades and back it up securely. The chart uses Recreate with a claim, so plan for brief downtime. Choose either this tunnel or the separate direct hub (`connectorHubSecret`). The proxy runs separately. Keep its token out of the chart. The optional `connectorSigningSecret` provides `signing.key` to the selected hub for signed updates.

The log Secret is mounted read-only at `/logging-tls`. For mutual TLS set `STRATUM_LOG_FORWARD_CERT` and `STRATUM_LOG_FORWARD_KEY` to file paths in that mount. Other supported settings include `STRATUM_LOG_ROOTS`, `STRATUM_EVENT_DAYS`, `STRATUM_SYSLOG_DAYS`, `STRATUM_TRUSTED_PROXIES`, `STRATUM_ACCESS_TEAM`, `STRATUM_ACCESS_AUD`, `STRATUM_REQUIRE_MFA` and `STRATUM_SESSION_IDLE`. Scope trusted proxies to the ingress. Use only writable directories under /state for local journals. Scratch data is lost on pod replacement.

For plain `k8s.yaml`, put the same string values in the optional `stratum-runtime` ConfigMap and log certificates in the optional `stratum-log-tls` Secret. Replace the api-state emptyDir with a persistentVolumeClaim and set the deployment strategy to Recreate before enabling a tunnel. Restart the deployment after changing settings. Keep credentials in the existing Secret. Its values override duplicate ConfigMap keys, so define tunnel settings only in the ConfigMap.

## Recovery
For Docker Compose installations use `./stratumctl backup verify` and `./stratumctl restore NAME` ([details](#upgrade-back-up-and-restore)). Otherwise stop the API, all workers and any Stratum Relay hub before copying the complete state volume for SQLite. With PostgreSQL take a consistent database dump and separately escrow the matching key. Encrypt backups. Restore into an isolated environment with polling egress blocked, verify migration versions, account access and sample counts, then verify decryption against an authorized lab device before resuming. Never start two independent restored schedulers against the same fleet.

## Development
Use Python 3.12 in a virtual environment. Install with python -m pip install -r requirements-dev.txt. Run python db.py operator admin, then python -m uvicorn api:app --ws wsproto and python poll.py in separate shells sharing the same environment and working directory. Set LOCAL_HTTP=1 for loopback development only.

    python -m pytest -q
    ruff check .
    mypy --ignore-missing-imports --check-untyped-defs api.py db.py drivers.py poll.py tenancy.py wireless.py vpc.py vpc_worker.py routing.py gateway.py connection_checks.py connectors.py connector_link.py connector_hub.py connector.py connector_lab.py remote_results.py migrate_database.py
    node --check workflows.js
    node --check commands.js
    node --check enroll.js
    node --check unifi_hosted.js
    node --check meraki_networks.js
    node --check network.js
    node --check switch.js
    node --check vpc.js
    node --check fabric.js
    node --check appearance.js
    node --check releases.js
    node --check app.js
    node --check operations.js
    node --check diagram.js
    node --check diagram3d.js
    node --check scenes.js
    node --check race.js
    node --check monitor.js
    node --check ap.js
    node --check visuals.js
    node --check switch_models.js
    node --check demo.js
    node --check tests/browser.cjs
    node tests/menu.cjs
    node tests/switch_face.cjs
    node tests/motion.cjs
    node tests/centered.cjs
    node tests/add_relay.cjs

For browser tests, install Playwright for Node and Chromium in your development environment. Run `node tests/browser.cjs` from this directory. Set TEST_BROWSER to msedge to use installed Edge, or TEST_PYTHON to the path of your Python interpreter. Set STRATUM_TEST_DEADLINE=1 to include a real 60-second rehearsal timeout with the page closed. Tests start a temporary loopback server with a new database, exercise authentication and the local demo, then save screenshots under .ui_cache/.

To exercise PostgreSQL instead of SQLite, optionally install pgserver 0.1.4 and run pytest with STRATUM_TEST_POSTGRES=1. Tests create isolated temporary clusters and never use the deployment database URL.

GET /activity accepts hours (1, 24 or 168) and an optional site. Signed-in viewers and administrators receive 24 buckets with start time in Unix seconds and separate counts for online, partial and error outcomes.

Use GET /openapi.json for the API specification. Send X-Stratum with value 1 on every POST. POST /login with username and password, preserve the session cookie, then GET /inventory and GET /devices/{uid}/history. Admins may POST /devices with name, address, site, username and password, POST /devices/{uid}/refresh and GET /audit. POST /logout revokes the session. Health and schema endpoints are public. The console loads all assets locally.

### Publishing an update

Enable the release generator once per developer checkout with `git config --local core.hooksPath .githooks`. If this checkout already has custom hooks, chain the tracked pre-commit and pre-merge-commit scripts from those hooks. Use Python 3.12 and run commands in the repository root.

Keep the newest [agent handoff](CHANGELOG-AGENTS.md) up to date as work progresses. Add one line per user-visible change using `- Feature — Select a port to view secure MACs.` or `- Fix — A recovered port no longer shows a lockout.` Only these explicitly public lines enter the console. Without them, the generator labels the affected areas as a maintenance update. Internal notes and commit messages stay private.

Stage the handoff with the code. The hook generates and stages `CHANGELOG.md` and `releases.js` in that same commit. Versions use the UTC date and a daily sequence, e.g. `2026.12.17.1`. A fingerprint of the parent and staged files distinguishes separate builds. After committing, run `python release_notes.py --check` to verify both generated files against HEAD. Hooks are local and can be bypassed by web merges or other clones. If a release was missed, add a handoff entry listing the missing public changes, stage it, run `python release_notes.py`, commit and verify before deploying. Deploy API assets and SQL migration 037 together.
