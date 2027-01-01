# Operating a multi-organization installation

## Upgrade from the original console

Take a database backup and preserve the matching Stratum encryption key. Stop **all** old pollers and API replicas before upgrading. The old poller does not understand collector assignments. Apply the same image to all services before resuming. In Compose, stop the services and rebuild with `docker compose up -d --build`. Never discard the data volume during an upgrade.

On startup migration 002 places every existing switch in **Default organization** with the original site name, switch ID, encrypted credentials, lease state and poll history. Existing administrators become platform administrators with access to all organizations. Review those accounts before adding customers. Existing viewers receive only the default organization. Login events and legacy audit records remain visible to platform administrators in the default organization. Restoring an older version requires the matching pre-upgrade backup.

Migration 003 runs at startup on both SQLite and PostgreSQL. It replaces the platform check with a lookup table and copies both the device inventory and poll samples. Allow maintenance time and free space for those copies. The upgrade keeps site and organization assignments, collector routing, encrypted credentials, leases and history. Upgrade workers and the API together before enrolling a controller.

Migration 004 creates the encrypted AP report table. Upgrade both the API and workers. Existing controllers gain AP links after their next successful join inventory poll. Review the [wireless data permissions](#access-point-details) before upgrading.

Migration 005 adds wireless client observations. Each associated station contributes up to one row per poll. At the default two-minute interval, budget about 720 observations per continuously associated client per day. Include indexes and backup retention in capacity planning. Review [client visibility](#wireless-client-details) with site administrators before deployment.

Migration 006 creates vPC change and lock tables. It enables guided plans and rehearsals for administrators. The normal deployment has no write worker or configuration credentials. Read the [vPC guide](vpc.md) for scope, recovery and isolated lab requirements.

## Switch organizations and sites

Open **Organization** or **Site** below the logo. The tabs list only authorized organizations and sites. Search by name or location, then click a result or use the arrow keys and Enter. Changing organization opens that organization’s dashboard. Selecting a site retains the current monitoring view. From an organization-wide management page, selecting a site opens its dashboard. The compact header and phone layout also provide selectors.

Choose an **organization** and then a **site** in the desktop header. Use the building and pin buttons in compact navigation or the mobile drawer. The picker searches by name or location. Site pages like Network-wide, Monitoring, Devices, Wireless and Routing show only the selected site. For a wider view, use these sidebar pages.

- **Overview → Organizations** lists every organization you can open with its status, sites, devices online / needing attention / offline, Stratum Relays, firmware off target, administrators and site tags. It is the landing page when you have more than one organization.
- **All sites**, at the bottom of the site list in the switcher, lists every site in the organization with its health, tags and collection path, and has **Add site**, which is in the switcher as well. The **⋯** button on a row has the rest: clients, VLANs, Stratum Relays, DHCP/DNS agents, the PDF, edit and remove.
- **Relays → All relays** lists the Stratum Relays of every site with their state, version and last contact, and what needs attention first. **Add Stratum Relay** starts here. **Stock** has the boxes that are not at a site yet, and **Updates** which version runs where. For every site at once, the **Stratum Relay** column of **All sites** shows which sites have a Stratum Relay and whether it is connected.
- **Administration** contains **Health**, **Inventory** (every device in the organization), **Firmware**, **Administrators**, **Audit log** and, for platform administrators, **Settings**.

**Administration → Site settings** shows the chosen site's name, location, tags, networks, collection path and your access. Changing views does not grant additional permissions.

## Set up a customer

**Overview › Getting started** walks an organization's administrators through steps 2–5 inside the console and shows what is left ([getting-started.md](getting-started.md)).

1. Sign in as a platform administrator. Choose **Add organization** in the organization list of the switcher or on **Organizations**. Only the name is required, and the organization is open as soon as it is added. Optionally fill in **First site** and **First administrator**: a new username with a password of at least 14 characters, or an existing username with the password left blank. That account gets Full access to the new organization only and can run steps 3–5 itself. Nothing is created if the site or the administrator cannot be added. The networks, customer identifier, time zone and collector pool are under **More options**. To add more administrators later without opening the organization, use **⋯ → Add administrator** on its row in **Organizations**. The **Administrators** column there lists everyone with Full organization access. Use `local` for a shared worker with nonoverlapping destinations. A collector name selects a worker pool and cannot be changed after creation.
2. Set management networks to comma-separated IPv4 CIDRs within the API's MANAGEMENT_CIDRS. Networks must not overlap those delegated to other customers on the same pool. Only platform administrators may enroll devices when an organization has no assigned ranges. An empty global allowlist disables all enrollment.
3. Choose **Add site** in the site switcher. Enter the address, or latitude and longitude, which place it on the [site map](site-map.md), and the site's subnets with **Add network**. Under **More options**, add tags (short words such as `retail` or `east`). The subnets are optional and need not be in the organization's assigned networks ([subnets entered on a site](#subnets-entered-on-a-site)). **Copy alert rules from** starts the site with another site's alert rules. Assign disjoint site subnets if site administrators need to enroll devices. With no assigned networks, site administrators can still view devices and request polls.
4. Open **Administration → Administrators → Add administrator**. Choose **Organization access**: **Full** (manages every site, device and administrator), **Read-only** (sees every site) or **None**. With None, give a privilege per site, or per site tag: **Full** (site administrator), **Read-only** or **Monitor-only** (device health without client details). A tag grant covers every site carrying that tag, including sites tagged later. The highest privilege wins when grants overlap. For a new account enter a password of at least 14 characters. Usernames are installation-wide, so only a platform administrator can add an account that already exists outside this organization. Leave the password blank to change an account that is already in this organization. Organization administrators (Full) delegate everyone in their organization. A site administrator gives Read-only or Monitor-only access to the site they are working in. Nobody can change or remove their own access. Removing access takes effect on the next request. Sessions end only when the account has no organization left.
5. Use **Devices → Add switch**, select the vendor or network OS, then choose the exact switch platform and site. Controllers use **Wireless → Add controller**. Organization administrators may also create an unscoped site by entering a new site name during enrollment. A site administrator can enroll only at their assigned site. Recheck the active organization before adding a device.
6. From **Overview**, **Open** a site to work in it. An organization administrator can change site names, locations and tags, remove empty sites nobody has site access to, or use **Move site** from device details. A move stays inside the same organization and transfers visibility of the device and its full sample history, including available client observations. Devices must satisfy destination network rules.

Organization Full is the organization admin column, a site Full privilege the site admin column, and Organization Read-only or a site Read-only privilege the viewer column. Monitor-only is a viewer without client lists (wired clients, wireless clients, top talkers and client details return 403).

| Permission | Platform admin | Organization admin | Site admin | Viewer |
|---|---|---|---|---|
| Read inventory, wireless data, interfaces, polling activity and history | Any organization | Assigned organization | Granted sites | Granted scope |
| Read wired client MAC addresses | Full | Full in organization | Full in site | Counts only |
| Read wireless client MAC addresses | Full | Full in organization | Full in site | Last three octets only |
| Read operational audit, request polls | Any organization | Assigned organization | Assigned site | No |
| Enroll with read-only credentials | Allowed networks | Delegated organization ranges | Delegated site ranges | No |
| Edit sites and move devices | Yes | Within organization | No | No |
| Enter subnets on a site | Any | Private, for its Stratum Relay | Private, for its Stratum Relay, own site | No |
| Create organizations | Yes | No | No | No |
| Manage administrators | Any organization | Every privilege and site in organization | Read-only and Monitor-only at their site | No |
| Open an interactive switch console | Separate grant | Separate grant in scope | Separate grant in scope | No |

The [console grant and device account](routing.md#enable-an-interactive-session) determine interactive access. Read-only enrollment does not authorize configuration. Manual SSH changes have no automatic rollback.

## Subnets entered on a site

A platform administrator, an administrator with Full organization access and an administrator of the site enter a site's subnets on the site itself: with **Add site**, **Edit site**, **Site settings → Edit subnets**, or in the site's Stratum Relays window. Nobody has to add them to the organization first.

- What a **platform administrator** enters is also added to the organization and to the networks this server allows.
- What **anybody else** enters outside the organization's networks stays on the site and works through the **Stratum Relay** there. This server never connects to it itself. Without that rule, an administrator of one customer could point the server at another customer's network, or at the network the server is in, by typing its range.
- Such a subnet is private and /16 or smaller. A public or larger one takes a platform administrator.
- A subnet that another organization on the same collector uses, or another site of the organization, is refused. The refusal does not say whose it is, and is logged.
- Devices in it can be added once the site has a Stratum Relay. The site cannot go back to being read by this server while it has devices there. To allow that, a platform administrator adds the subnet to the organization under **Organizations → Edit organization**.
- An administrator of one site changes its subnets only, not its name, address or tags. Tags can give people access. Every change is in the audit log with the subnets before and after.

## Your account and profile picture

### The menu

The menu has ten sections: Overview, Relays, Network, Wireless, Security, Authentication, Troubleshooting, Operations, Configuration and Administration. All of them start closed. Click a section to open it. An open section shows all its pages: there are no submenus. **Troubleshooting** holds the tools for finding a fault: ping and traceroute, speed test, cables and optics, packet capture, call quality, syslog and traps, and the system log. What you open stays open in that browser tab, also after a reload, until you log out.

A closed section is highlighted when it holds the page you are on. It also shows how many problems its pages count, or the Health dot, so nothing is missed while it is closed. **Search** (Ctrl+K) finds any page and names its section. You only see sections and pages your role may open.

### Your account

Your picture (or initials), name and role are at the top left of the console, under the logo, with **Account** and **Log out** below them. In the compact sidebar, click the picture for your account and the icon under it to log out.

**Your account** has:

- **Profile picture** — **Upload picture** takes a PNG, JPEG, WebP or GIF up to 25 MB; drag and zoom to place it in the circle, then **Save picture**. **Remove** goes back to your initials. Everyone sets only their own picture, whichever way they sign in.
- **Profile** — your display name, and your username, email and access. An administrator changes your email, because invitations are addressed to it.
- **Appearance** — the color theme for this browser.
- **Passkeys**, **Two-step sign-in**, **Password** and **Sessions** — [sign in with a face or fingerprint](signing-in.md), set up an authenticator app, change your password, and see and sign out the devices you are signed in on. Accounts from single sign-on manage the first two at their identity provider.

The picture appears next to your name and on the Administrators page, for people who can already see you there. The browser crops it to 256 × 256 pixels before sending, so camera location and other metadata never leave the computer. The server accepts only a square PNG or JPEG of at most 200 KB and stores it in the database (`user_pictures`), so backups include it. Setting and removing a picture is recorded in the audit log.

## Collector boundaries

A worker claims only rows matching its COLLECTOR environment variable, defaulting to `local`. For overlapping private IPv4 spaces, use separate collector names, workers, trust stores and network routes. An address can be enrolled once within a collector pool. Use identical pool names only for replicas that reach the same physical networks. Device names are unique within an organization.

Each additional pool requires a trusted worker running `python poll.py` with the same PostgreSQL database, STRATUM_KEY and its own COLLECTOR, MANAGEMENT_CIDRS and trust files. The API needs the union of allowed networks. The worker rechecks its own allowlist before connecting. Assigning a name in the console does not provision or verify a worker. With no matching worker, devices remain queued.

Isolation is enforced in the API and by database relationships. The database, encryption key and worker processes belong to one trusted operating environment. There is no database row-level security or untrusted remote collector protocol. Do not give tenants database access, worker control or master keys. Use separate installations where independent infrastructure or cryptographic isolation is required.

## API

Use GET /inventory after login. The response includes user.organizations, user.tenant, the effective role, visible sites and scoped devices. Send the selected ID as the X-Stratum-Organization request header for **every** call to the selected organization. Without it, Stratum uses the default organization if permitted, otherwise the first assigned organization by name. Unknown or unassigned organizations return 403. Accounts with Organization access None also send **X-Stratum-Site** (URL-encoded site name) to choose among their sites; `user.sites` lists them and `user.scope` is the site in effect. An ungranted name falls back to the first granted site. `user.access` (full, read, none), `user.privilege` and `user.monitor_only` describe the access in effect. Continue sending X-Stratum with value 1 for POST requests. See /openapi.json for input types.

- POST /organizations and /organizations/current create and update the active customer. On create, an optional `administrator: {username, password?}` gives that account Full access in the same transaction (platform administrators only). POST /organizations/administrators `{organization, username, password?}` does the same for any existing organization. A password is required for a new account and refused for an existing one, which keeps its password and other organizations. Overview rows carry `administrators` (usernames with Full access) where the caller has Full access, otherwise `null`. GET /organizations/overview summarizes every organization the account can see as a whole (platform administrators: all).
- POST /sites creates a site. It accepts `tags` (space or comma separated, up to 10) and, when creating, `copy_alerts` (an existing site whose alert rules are copied). A site that anyone has site access to cannot be removed (409). Supply the original name in the original query parameter to edit one. POST /sites/remove accepts a name.
- POST /devices/test-connection accepts the switch platform, address, site, username and password. It checks a single identity on the assigned collector without enrolling the device. Allow at least 28 seconds at the proxy. Never log request bodies.
- POST /devices/{uid}/site moves a device within its current organization.
- GET /members and POST /members list and assign access within the caller's delegation. A member is `{username, access: full|read|none, sites: [{site, privilege}], tags: [{tag, privilege}]}` with privileges full, read or monitor. The older `{role, site}` body is still accepted (admin without a site is Full, viewer without a site is Read-only, a site makes it a site privilege). Organization admins manage their organization; site admins see people whose only access is their site and grant Read-only or Monitor-only there. POST /members/revoke accepts a username query parameter.
- GET /wireless/clients lists stations from the current AP reports of authorized C9800 controllers. Use the site query parameter to narrow it. Viewers receive shortened MACs.

## Add switches

1. Select the organization and optional site. Open **Devices → Add switch**. The [platform picker](add-switch.png) offers Cisco Nexus NX-OS, Cisco Catalyst IOS XE, Cisco Catalyst classic IOS, Cisco Business 250 and 350, Arista EOS, Dell SmartFabric OS10, HPE Aruba AOS-CX, HPE Aruba AOS-S, Juniper Junos OS and SONiC OpenConfig. The selection fixes the polling driver and protocol.
2. Enter the name, management IPv4 address and site on the [connection screen](switch-connection.png). Confirm the site hint before entering a new name. Use a dedicated read-only monitoring account. Changing the platform clears credentials.
3. Choose **Test connection** for a [read-only identity check](switch-tested.png). A successful check displays the model, serial number and software version on the connection and review screens. Changing the address, site, account, password or platform clears the result. Testing is optional.
4. Check the [review screen](switch-review.png) and use **Add switch and poll**. This queues the first inventory read. Check the switch detail panel for the actual result. Registration alone cannot confirm reachability.
5. To enroll several switches, select **Add another switch at this site** before submitting. The site and platform carry forward. Enter a new name, address and credentials each time. Use **Back** to change vendor.

The offline demo has a [mobile-friendly picker](mobile-add-switch.png) in Devices. It displays a [simulated identity](mobile-test.png) without credentials or network access. Simulated switches stay in memory for the current page session.

### Connection checks

Only administrators can request a check. The API and worker enforce the current organization, site, collector, session and address rules. Checks use the same driver, trust store and management network as inventory. The worker reads identity only. A successful read verifies access to those resources. Interface, routing and interactive SSH permissions are independent. A partial response lists unavailable fields explicitly. For a stack with multiple chassis, Stratum avoids assigning an individual member's serial to the whole stack.

Use the upgraded worker and API with migration 008. A single-use encrypted request waits for the assigned collector. A worker clears the encrypted credentials from the queue when it claims the test. Requests expire after 22 seconds. The API removes the temporary row on completion or cancellation, and the worker sweeps expired rows. Cancel stops waiting for the result. A device read already in flight may finish. No device, site or poll history is created. The audit log records the requesting actor, address, site and time. There is a limit of one active check per account and twelve requests per minute.

If the collector does not respond, check that a worker for the organization's pool is running and uses the same database and encryption key. Check the selected platform, TLS trust or SSH host keys and account permissions if the switch identity is unavailable. The test never retries with another protocol.

## Platform profiles

All hardware and firmware combinations require lab validation. The platform selector is explicit. The worker never tries another protocol or automatically weakens certificate or SSH policy. A dash means that a field was unavailable.

| Profile | Read-only collection | Current limitations |
|---|---|---|
| Cisco Nexus / nxos | NX-API HTTPS, [show version](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/command-reference/show/b_n9k_show_commands_103x/m_v_showcmds.pdf#page=10) and show interface status | Structured JSON only |
| Arista EOS / eos | [eAPI JSON-RPC](https://labguides.testdrive.arista.com/2025.3/automation/eapi/) with show version and [show interfaces status](https://anta.arista.com/v0.8.0/api/tests.interfaces/) | Requires command authorization and JSON support. Hostname is not collected |
| Cisco Catalyst IOS XE / iosxe | RESTCONF [native hostname and version](https://developer.cisco.com/codeexchange/github/repo/jillesca/xe_hello_world_restconf/), [device inventory](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-device-hardware-oper.yang), [operational interfaces](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-interfaces-oper.yang) | Reference models from 17.12.1. Multiple chassis do not produce a single serial number. VLAN membership is unavailable |
| Cisco Catalyst 9800 / c9800 | RESTCONF over HTTPS, device identity, joined APs, current client count and AP join records | [IOS XE 17.12.1 model reference](#cisco-catalyst-9800). Client details and up to 24 hours of observations for currently associated stations |
| Cisco Catalyst classic IOS / ios | SSH exec, [show version](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960/software/release/15-2_3_e/command/reference/cr_2960/cli2.html) and [show interfaces status](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960xr/software/15_2_7_e/command_reference/b_1527e_2960xr_cr/interface_and_hardware_commands.pdf#page=45) | Targets 2960-family IOS 15.2 style output. Requires noninteractive exec and password authentication. No enable mode, interactive terminal, paging or legacy algorithm exceptions |
| Cisco Business 250, 350 / cbs | SSH shell on port 22 with fixed show commands. See [Cisco Business switches](cisco-business.md) | Privilege level 15 for VLANs, descriptions and backups. No traffic rates. Simulated switches only |
| SONiC / sonic | RESTCONF [OpenConfig interfaces](https://github.com/sonic-net/sonic-mgmt-framework/blob/master/CLI/actioner/sonic-cli-if.py) and [system hostname](https://github.com/sonic-net/SONiC/blob/master/doc/mgmt/OpenConfig_System.md) | Requires a distribution exposing these models over RESTCONF with HTTP Basic authentication. Model and serial depend on [OpenConfig chassis state](https://github.com/openconfig/public/blob/master/release/models/platform/openconfig-platform.yang). Version uses [system software-version](https://github.com/openconfig/public/blob/master/release/models/system/openconfig-system.yang) or chassis state. VLAN membership and gNMI-only distributions are unsupported |
| Dell SmartFabric OS10 / os10 | RESTCONF over HTTPS 443 with Accept: application/json: [dell-system-software:system-sw-state/sw-version](https://www.dell.com/support/manuals/en-us/smartfabric-os10-emp-partner/smartfabric-os-user-guide-10-5-1/translated-restconf-requests-example?guid=guid-eafc470e-3d65-44de-9c04-37f508cb0d66&lang=en-us) (the request OS10 itself gives for show version), [dell-system:system/hostname](https://www.dell.com/support/manuals/en-us/smartfabric-os10-emp-partner/smartfabric-os-user-guide-10-5-1/system?guid=guid-df57fe51-7d79-4eaa-ba08-e9ccb33836a5&lang=en-us), then ietf-interfaces:interfaces-state, falling back to ietf-interfaces:interfaces | [Enable RESTCONF](https://www.dell.com/support/manuals/en-us/smartfabric-os10-emp-partner/smartfabric-os-user-guide-10-5-1/configure-restconf-api?guid=guid-352faab1-bde6-4d00-ac89-cba151bcf36a&lang=en-us) with rest api restconf and a certificate trusted through DEVICE_CA. Use a sysadmin or netoperator account. Model comes from sw-platform and release from sw-version. The service tag is not in that reply, so the serial stays unavailable and a connection test shows partial. Only front-panel ethernet ports (including breakouts) and port channels are kept. Speed is read from the ietf-interfaces speed in bits per second. The paths are documented by Dell; the reply leaf names follow the YANG models and have not been confirmed on hardware. Older Dell OS9 and N-Series (OS6) switches are not supported. VLAN membership, routing tables and guided configuration are unsupported |
| HPE Aruba AOS-CX / aoscx | AOS-CX REST API v10.08 over HTTPS 443 with a login session: /system identity, chassis product_info and /system/interfaces. See [HPE Aruba switches](aruba.md) | Read-only REST access mode and an operator account. Front-panel ports and LAGs only. Synthetic fixtures only |
| HPE Aruba AOS-S / aoss | AOS-S REST API v7 over HTTPS 443 with a login session: /system/status, /ports, /port-statistics and /vlans-ports. See [HPE Aruba switches](aruba.md) | Operator account for monitoring. ARP and configuration history need a manager account. Synthetic fixtures only |
| Juniper Junos / junos | Junos REST API over HTTPS on port 3443: [get-software-information, get-chassis-inventory and get-interface-information](https://www.juniper.net/documentation/us/en/software/junos/rest-api/topics/task/rest-api-submitting-get-request.html) with an Accept header of application/json | [Enable the REST API](https://www.juniper.net/documentation/us/en/software/junos/rest-api/topics/example/rest-api-configuring-example.html) with HTTPS and a certificate trusted through DEVICE_CA. Stratum always uses port 3443, the Junos default. Use a read-only login class. Only physical ge, xe, et, mge, fe and ae interfaces are kept. Model and serial come from a single-member chassis. A Virtual Chassis or dual routing engines leave them unavailable unless all members agree. VLAN membership, routing tables and guided configuration are unsupported. Not yet exercised on hardware |

HTTPS profiles use port 443. Ensure the management IP is in the certificate subject alternative names. For private PKI in Compose, mount the PEM bundle by placing it at trust/devices.pem and setting DEVICE_CA=/trust/devices.pem in .env. For classic IOS, provide a verified OpenSSH known_hosts file in trust/known_hosts. Validate keys independently before granting trust. For other deployments, mount read-only files and set DEVICE_CA and DEVICE_KNOWN_HOSTS to the worker paths. The older NX_CA setting remains the fallback CA bundle. Never commit trust files.

### Switches with a self-signed certificate

Most switches ship with a self-signed HTTPS certificate (on Catalyst IOS XE it is the built-in `TP-self-signed-…` certificate), and it rarely names the management IP, so no `DEVICE_CA` bundle can verify it. Stratum then stops before sending anything: the poll shows **Certificate not trusted** with the certificate's SHA-256 fingerprint, and Test connection shows the same before the password is sent.

1. Open `https://<management IP>` (port 3443 for Junos, 4343 for Aruba Mobility) in a browser on the same network, view the certificate and compare its SHA-256 fingerprint with the one Stratum shows.
2. Choose **Trust this certificate and poll again** on the device page, or **Trust this certificate and test again** while adding the switch. Administrators only; each trust is audited as `trust certificate`.

Every later connection compares the presented certificate with that pin right after the TLS handshake, before the password is written, and refuses a different one (**Certificate changed since it was trusted**). Regenerating the switch certificate, or replacing the switch, needs one more confirmation. The pin is stored with the encrypted account as `<login>;pin=<sha256>`, travels unchanged to Stratum Relays, and never reaches the device: HTTPS and SSH logins use the login alone. A certificate that `DEVICE_CA` already verifies needs no pin. Classic IOS (SSH) uses `known_hosts` instead. On [Cisco Business](cisco-business.md) switches the pin is the SSH host key. **Connection refused on port 443** means HTTPS or the API is off on the switch (on IOS XE: `ip http secure-server` and `restconf`).

Use a dedicated least-privilege device account. Restrict worker egress to the correct management networks. Sample counts cover reported interfaces, including logical interfaces when returned by a vendor. The UI displays unavailable data and partial polls separately from successful polls. No profile sends configuration changes.

## Clients at a site

**Network → Clients** is the one place for clients. It lists every client at the selected site, wired and wireless, in one table with its connection (an Ethernet cable icon for wired, a Wi-Fi icon whose arcs follow the signal for wireless), name, **IP address**, **MAC address** and what it connects to (switch and port with VLAN, or access point with SSID, band, channel and signal). It replaces the separate Wired clients page and the Clients tab under Wireless; old links to either open Clients already filtered to wired or wireless. With no site chosen it lists every site and adds a Site column. Open it from the sidebar, from **Clients** on a row in **Sites**, or from **Site settings**.

- Wired rows come from the switches' latest MAC tables, wireless rows from the controllers' latest station reports. Nothing new is polled or stored. The note under the filters names each switch that adds no wired clients and why (no current poll, or its last poll returned no MAC table), and says when a controller has not reported yet.
- Each MAC appears once. A station that a controller reports is listed as wireless, even though its MAC is also learned on the access point's switch port. A wired MAC seen on several ports keeps its most direct sighting; the **Connected to** cell says when that sighting is only through an uplink, trunk or shared port.
- Wired IP addresses come from the switch ARP tables and can be blank, for example when the gateway is not a managed switch. Filter **No IP reported** to find them.
- Search by name, IP, MAC (any format), switch, port, VLAN, access point or SSID. Filter wired or wireless (or click the Wired and Wireless tiles), filter by SSID, and sort by name, IP, MAC, connection or weakest signal. Select a wired connection to open the switch port, a wireless client for its signal history, or an access point for its details. Devices, access points and clients open in the center of the screen, and full screen on a phone.
- Wired rows need an administrator account. Viewers see wireless clients only, with shortened MACs.

## VLANs at a site

**Network → VLANs** lists every VLAN at the selected site with its subnets and the clients on it, wired and wireless. Open it from the sidebar, from **VLANs** on a row in **All sites**, or from **Site settings**. Select a VLAN to list its clients with IP address, MAC address and connection.

- A client's VLAN is the VLAN its MAC was learned on in a switch MAC table (the same reports as **Clients**). Wireless controllers do not report a VLAN, so a wireless station takes the VLAN its MAC was learned on by a monitored switch (the access point port in local switching, or the controller's uplink in central switching). Otherwise it takes the VLAN whose gateway subnet holds its IP address. Stations with neither are grouped under **VLAN not reported**, with their SSIDs.
- **Gateway** subnets come from connected routes on VLAN interfaces (`Vlan105`, `irb.105`, `BVI105`) in each switch's latest routing snapshot, so they appear only where routing collection is on. Several switches with the same gateway subnet (HSRP, VRRP, vPC) share one line.
- Client addresses outside every gateway subnet of their VLAN add a /24 marked **From client addresses**. It is a guide only; the real mask may be different.
- Nothing new is polled or stored. Wired clients need an administrator account, like Wired clients; viewers see wireless clients only.

## Wired clients and site links

See [multivendor discovery](operations.md#multivendor-wired-discovery) for release profiles and SSH host trust on SONiC and OS10. Choose **Wizards → Enable LLDP / CDP** to review a Cisco discovery plan.

**Network diagram** draws one site at a time, from the core down. Two cables between the same pair of devices are one line that lists both. The bar above the drawing turns layers on and off: **Traffic**, **Port labels**, **Clients**, **APs**, **Collection** and **Discovered**. It also holds zoom and **Fit**.

**Traffic.** Dashes move along each link in the direction the traffic flows, faster on busier links. A link turns yellow from 60% and red from 85% of its speed. The rates come from each device's last poll, so they change when the device is polled (every 120 seconds by default), and the footer shows their age. Links without rates have no moving dashes. Browsers set to reduce motion show the rates without movement.

**Clients.** Turn on **Clients** to see who is connected. Each switch or controller gets a list of its clients with the port (or access point) they are on, and their download (↓) and upload (↑), busiest first. Select a client for its details, or **See all** for the whole list. **Find client** searches wired clients by name, address or port.

- A wired rate is the rate of the switch port. When several clients share a port, such as a phone with a PC behind it, they are one row with the port's total, because a switch does not count traffic per client.
- A wireless rate is what the controller counted for that client between the last two polls, so it needs two polls. Clients appear on the switch that hears their access point over LLDP or CDP, otherwise on the controller.
- Clients that are seen only through a link to another device are counted below the diagram, not drawn on a port they are not on.
- Rates need a device that reports them: Catalyst IOS XE switches and Catalyst 9800 controllers today. On other platforms the port is shown and the rate is a dash. Wired clients need an administrator account.

**How links are matched.** Reports from both ends of a cable become one link. Select a link to see its ports, speed, the rate each way and who reported it. **Check** lists the links that the reports do not fully confirm: only one end reported it, the other end does not list it, or one port hears several managed devices.

**Correct the diagram.** Administrators select **Edit diagram** to:

- drag a device, or move the focused one with the arrow keys
- drag the round end of a link to another device, or pull a new link from a device's **+**
- select a link to set its ports or hide it
- use **Undo** or **Auto-arrange**, then **Save** or **Cancel**

The saved drawing is shared by everyone who can see the site. It changes only the drawing: nothing is sent to a device, and neighbor reports elsewhere in Stratum stay as reported. If two administrators edit the same site, the second to save is asked to reload first. Saves are in the audit log.

**Clients** (filtered to wired) lists the latest dynamic unicast forwarding entries for the selected organization and site, one row per MAC at its most direct sighting. Search by MAC (plain, dotted, hyphenated or colon-separated), IP, LLDP or CDP name, VLAN, switch or interface. **Network diagram → Clients** highlights matching switches at a site. Select a result to open the switch face at that interface when it is present in the port inventory. Switch detail also supports MAC search and shows up to 50 records for a selected port. Use Clients for the complete list.

In **Devices**, select a switch and use the port filter to find neighbors, learned MACs, multiple addresses or a reported empty table. Missing tables do not qualify as empty. Search matches advertised names, roles, platforms and management addresses as well as the visible client records. The neighbor card is separate from the learned MAC table. A name is assigned to a learned MAC only when the advertised source address and local port match and the name is unambiguous. An enrolled same-site neighbor links to its switch and to the advertised remote port when that port can be matched.

Administrators can choose **Trace MAC** for a snapshot of the same MAC and VLAN across fresh switch reports at this site. Select another sighting to open that port. The lookup uses the existing scoped site report and compares addresses in browser memory. It creates no history or URL containing the MAC. The latest poll times can differ across switches.

A switch learns a source address on the port where frames arrive. The same address can appear at several hops or on multiple VLANs. Check the neighbor and downstream switch before interpreting an observation as a physical attachment. Switch and port counts use distinct MACs while the list preserves each port, MAC and VLAN combination. Quiet hosts can age out. No probing, reverse DNS or configuration is performed.

Each sighting carries an **Observation** label with its reason: *Advertised here* (the MAC sent LLDP or CDP on this port), *Learned here* (the only MAC on an access port, likely but not confirmed), *Behind phone*, *access point* or *unmanaged switch* (a neighbor advertises itself on the port), *Shared port*, *Seen through uplink* (the port connects to a managed switch at the site), and *Aggregate* or *Trunk*. Trace MAC orders sightings from the most direct, states a verdict, names switches without a current report and links the managed peer behind an uplink. Evidence ends at an unmanaged device or a switch without a current client report.

### Discovered devices

**Devices → Stratum Discover** lists switches and routers that enrolled devices advertise over LLDP or CDP at the same site but Stratum does not manage. Reports of one device from several switches merge into one row. A name already used by an enrolled device, more than one advertised address, or a name or address used at another site is marked **Needs review**; its wizard opens without an address so nothing is assumed. A device whose reporting switch is stale is **Expired**. Phones, access points and endpoints are listed separately. Administrators choose **Review → Add switch** to open the wizard with the advertised name, site and address filled in; the platform, the address and a connection test still need confirmation before anything is saved. On **Network diagram**, **Discovered** shows the same unmanaged switches as dashed tiles connected to the reporting ports, and a dashed link means only one end reported it. **Discovery readiness** on the same page lists switches that add nothing to discovery and prepares the LLDP and CDP settings as a reviewed plan. See [Network discovery](discovery.md) for the settings and rollout recommendations.

### Catalyst IOS XE collection

Use a read-only monitoring identity with access to the relevant RESTCONF operational containers. Verify against the installed release in an isolated lab. These are Cisco's 17.12.1 YANG models. Each path is relative to `/restconf/data/`, prefixed with the model's full module name and a colon.

| Model | Container | Use |
|---|---|---|
| [interfaces](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-interfaces-oper.yang) | `interfaces` | Per-interface statistics `rx-kbps` and `tx-kbps`, converted from decimal kilobits to bits per second |
| [matm](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-matm-oper.yang) | `matm-oper-data` | Dynamic VLAN forwarding entries from the [Cisco MAC Address Table Manager](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/222060-troubleshoot-mac-address-table-manager-o.html) |
| [lldp](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-lldp-oper.yang) | `lldp-entries` | Peer name, source MAC, ports, management address and enabled capabilities such as telephone, bridge or access point |
| [cdp](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-cdp-oper.yang) | `cdp-neighbor-details` | Neighbor links, advertised platform and source port MAC when available |
| [arp](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-arp-oper.yang) | `arp-data` | IP only when a single address matches that MAC on a VLAN interface with the same VLAN number |
| [native](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-switch.yang) | `native/interface` | Only `switchport mode` (trunk or access) and the access VLAN from `switchport-config/switchport`, so trunks show as **trunk** and the site-wide VLAN wizard knows which uplinks to extend. Nothing else from the configuration is kept |

Optional reads run on Catalyst switches reporting 17.12 or a 17.12 patch release with port data. Each has a four-second limit and an 8 MiB decoded limit within a 23-second collection budget. MAC reports above 30,000 normalized entries are unavailable. Missing tables leave the corresponding fields unavailable. Check supported models, permissions, deployment limits and switch load before enabling a large site. An empty MAC table means the switch reported no matching entries. Other switch platforms do not yet collect wired clients.

The diagram uses same-site address matches or unambiguous shortened names. It cannot resolve every alias or prove a cable path, so an administrator can [correct it](#wired-clients-and-site-links). Dashed collection paths show monitoring relationships. Neighbor metadata, rates and counts are part of regular device samples and are visible to scoped viewers. The forwarding entries with full client MACs are kept separately in the encrypted latest snapshot. Administrators can read current reports through `GET /wired` with optional `site` and `device` filters. A completed poll replaces or clears that device's snapshot. A move clears it and an overdue report stops being served 60 seconds after its next scheduled poll, including during a queued refresh. Backups may retain encrypted copies. Upgrade remote collectors and the hub together for the new result fields.

### NOC dashboard

The board shows the selected site, most urgent first:

- **Status summary.** What needs attention, devices up, the internet link with its latency, client traffic, exploited CVEs and the next maintenance. Each figure opens the page behind it.
- **Needs attention.** Everything wrong right now in one list, worst first, with how long it has lasted: open issues, polls that fail, internet links that are down or losing packets, and a site whose Stratum Relay is offline. Security alerts nobody dismissed are in it too, one row per Security page, and leave when they are dismissed. One cause is one row. A device with an open issue is not repeated for its failed poll, and devices that went quiet with the site's Stratum Relay are counted on the Stratum Relay's row. Problems from the last 10 minutes are marked **New**. A restart in the past 24 hours is listed last and not counted. If issues cannot be read, the board says so and never reports that nothing needs attention.
- **Devices.** Every device with its state, broken ones first.
- **Switch traffic and busiest ports** of one switch, then top clients, upcoming maintenance and CVE exposure.

Use **Customize** to name the board, choose the switch, pin up to six ports and hide panels. Before customization the board follows the first switch that reports traffic. Pinned ports get a card with their own trend and keep their names during a missing poll. Each account, organization and site gets separate browser-local settings.

For a shared display, use a scoped viewer account and set up each display in its own browser profile. Normal sign-in and session expiry apply. Select **Wall display** and bookmark the resulting URL. Reopening it restores the layout. Browser full screen may require another user gesture. Use **Exit display** or Escape to return. From a width of 1150 pixels the wall display is exactly one screen: lists show what fits and count the rest, and maintenance and CVEs appear only in the summary. The clock shows how old the figures are and says **Not current** when no update arrived for a minute. The console checks for updates every 15 seconds while visible. The default worker interval is 120 seconds.

The chart uses up to 60 available polls, with each chart scaled to its own peak. Gaps denote missing rates. RX and TX totals separately sum recognized physical interface names, excluding logical interfaces, port channels and Catalyst Gi0/0 management. Coverage shows how many ports reported each direction. A forwarded packet can contribute once on ingress and again on egress. Avoid adding the two figures to estimate unique traffic. Busiest ports rank by the sum of reported directions. Rates come from the device's averaging window. Link speed is never substituted for a missing measurement.

## Cisco Catalyst 9800

1. Verify the intended IOS XE image and the controller's supported RESTCONF models in an isolated lab. Check [Cisco's Catalyst 9800 deployment guide](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/technical-reference/catalyst-9800-programmability-telemetry-deployment-guide.html) and [17.12.x wireless guide](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/17-12/config-guide/b_wl_17_12_cg.pdf#page=994). Physical verification is pending.
2. Confirm the worker trusts the controller certificate and the management IPv4 address is allowed for this organization, site and collector. Provide a dedicated account authorized for read-only access to the resources below. The worker uses HTTP Basic authentication over verified HTTPS on port 443.
3. Select the organization and site, then choose **Wireless → Add controller**. The [enrollment form](enroll-controller.png) preselects **Cisco Catalyst 9800 · IOS XE**. Fill in the details and choose **Save and poll**. The API accepts `platform` set to `c9800` on `POST /devices` with the existing enrollment fields.
4. Check the controller's latest report on [desktop](controller.png) or [mobile](mobile-controller.png). **Clients** counts current client entries. **Joined APs** uses the controller's aggregate. The **Access points** tab lists available join records, including APs that have left. A **Not joined** record alone does not establish an outage. Site filters follow the controller's assigned site. One AP can have records on multiple controllers.

The driver issues only the following fixed GET requests under `/restconf/data/`. These references use Cisco's IOS XE 17.12.1 YANG models.

| Model | Paths after the module prefix |
|---|---|
| [Cisco-IOS-XE-native](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-native.yang) | `native/hostname`, `native/version` |
| [Cisco-IOS-XE-device-hardware-oper](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-device-hardware-oper.yang) | `device-hardware-data/device-hardware/device-inventory` |
| [Cisco-IOS-XE-wireless-ap-global-oper](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-wireless-ap-global-oper.yang) | `ap-global-oper-data/emltd-join-count-stat/joined-aps-count`, `ap-global-oper-data/ap-join-stats` |
| [Cisco-IOS-XE-wireless-client-global-oper](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-wireless-client-global-oper.yang) | `client-global-oper-data/client-global-stats-data/session-stats/cur-ms-entries` |
| [Cisco-IOS-XE-wireless-client-oper](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-wireless-client-oper.yang) | `client-oper-data/dot11-oper-data`, `client-oper-data/traffic-stats`, `client-oper-data/client-wsa-info`, `client-oper-data/sisf-db-mac`, `client-oper-data/mm-if-client-history` |
| [Cisco-IOS-XE-wireless-access-point-oper](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-wireless-access-point-oper.yang) | `access-point-oper-data/radio-oper-data` |
| [Cisco-IOS-XE-wireless-rrm-oper](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-wireless-rrm-oper.yang) | `rrm-oper-data/rrm-measurement` |

## Access point details

Select an AP name in **Wireless → Access points** or in a controller's list. The [desktop](access-point.png) and [mobile](mobile-access-point.png) panels show the same report. Select an SSID to filter connected clients, or search by hostname, IP, visible MAC address or SSID. The **All** button clears the SSID selection.

- **Channel utilization** shows the controller's clear channel assessment percentage per radio slot. The band and channel come from radio operational data. A dash or **Unavailable** indicates a missing reading. A reported 0% is valid.
- **SSIDs** includes names from the AP's operational virtual AP configuration and the observed client associations. If the radio table is unavailable, unoccupied SSIDs may be missing.
- **Connected clients** includes only [associated stations](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-wireless-client-types.yang) on joined APs. The controller's total counts other client states too. Each client's latest RSSI comes from [Cisco traffic statistics](https://developer.cisco.com/docs/wireless-troubleshooting-tools/9800-telemetry-pipeline-sample-output/). More negative readings indicate weaker signals. The numeric reading is displayed alongside an approximate four-bar indicator.
- **Privacy and scope** determine how much of a client address is visible. Authorized administrators see full client MAC addresses. Viewers see the last three octets. Scoped viewers and administrators can see reported hostnames, IPs and client history. Review grants accordingly. The AP snapshot excludes account usernames and raw controller responses. Client details stay out of the main inventory and device sample history. The worker encrypts the latest AP reports using the installation key and replaces them with each completed controller poll. Backups may contain those encrypted snapshots.

The console requests `GET /devices/{uid}/access-points/{ap_id}` with the AP ID from the controller's latest inventory. Organization and site restrictions apply to each request. The endpoint returns 404 when no accessible report exists and 409 for a stale poll. Opening the panel sends no additional requests to the controller.

The worker reads each optional table once per controller poll when joined APs are present. It skips traffic statistics, hostname, IP and mobility tables when no associated clients were identified. These reads share a 23-second deadline from the start of collection. Each decoded table is limited to 16 MiB. Denied, oversized, incomplete or unsupported tables can leave detail fields unavailable even if the controller summary is online. Verify the required models, radio identifiers, field units and expected table sizes in an isolated lab.

## Wireless client details

Select a row under **Connected clients** to open the [client panel](client.png). The panel uses `GET /devices/{uid}/clients/{client_id}`, with the opaque ID from the AP report. A stale report returns 409. A missing station, missing snapshot or out-of-scope request returns 404. When the client moves between joined APs on this controller, the next refresh follows the station while the original AP remains in inventory.

- **Identity** comes from [Cisco's IOS XE 17.12.1 wireless client model](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-wireless-client-oper.yang). Stratum joins `device-hostname` and SISF address bindings to the associated client by MAC. It shows the IPv4 binding when available, otherwise the first valid IPv6 binding. The worker never performs reverse DNS or probes endpoints.
- **Signal strength** shows poll-time RSSI in dBm for the last 1, 6 or 24 hours. Hover, tap or use the arrow keys to inspect a sample. The chart leaves gaps for unavailable readings and extended polling delays. One reading appears as a dot. Some controllers may report a previous measurement.
- **Roaming history** prefers up to 64 controller associations from the last 24 hours using the reported AP name and association time. It can include repeated associations to the same AP. If those records are unavailable, the panel shows the first observed AP and changes in AP identity across polls. A change may include a disconnect and reconnect. Short visits between polls can be missed. Keep the controller clock synchronized.
- **Retention** is per controller and client MAC. Randomized MACs or a new controller start separate observation series. The API limits readings to the past 24 hours and only serves clients in fresh AP reports. Each completed poll removes older observations for its controller. If polling stops, records remain until polling resumes. Observation rows contain a controller-specific keyed token, device and AP identifiers, timestamp and nullable RSSI. Treat the records as sensitive. AP names for these observations come from current inventory and can be unavailable after an AP is removed.
