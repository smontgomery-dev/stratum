# Feature status
|Scope|Evidence|
|---|---|
|Accounts, roles, sessions, audit, inventory, migrations, polling activity query|Exercised with isolated SQLite and PostgreSQL databases|
|NX-API CLI, show version, show interface status, poll history and leases|Tested with simulated devices only|
|Arista EOS eAPI, IOS XE RESTCONF, SONiC OpenConfig RESTCONF, classic Catalyst IOS SSH exec|Read-only polling with synthetic HTTP or SSH fixtures. See [profile limitations](docs/administration.md)|
|Juniper Junos OS REST API and migration 010|Read-only identity and physical interface status over HTTPS port 3443 with sanitized JSON fixtures, including Virtual Chassis identity, partial results and denied access. Wizard selection checked in the browser. No routing, VLAN or configuration support. Hardware and SQLite/PostgreSQL upgrade checks pending. See [profile limitations](docs/administration.md)|
|Dell SmartFabric OS10 RESTCONF and migration 011|Read-only identity and front-panel interface status over HTTPS 443. Paths taken from the OS10 10.5.1 user guide; reply leaf names tested with synthetic fixtures only, including the ietf-interfaces state and NMDA layouts, admin-down ports, breakouts, denied interface access and a 401. Service tag unavailable. Wizard selection checked in the browser. Hardware and SQLite/PostgreSQL upgrade checks pending. OS9 and N-Series (OS6) unsupported. See [profile limitations](docs/administration.md)|
|In-app updates with backup and rollback (Docker Compose, opt-in updater profile)|Update engine tested with real local git repositories and a simulated Docker host: backup before code changes, fast-forward only, three ready checks, console page, migrations and key check, service state, then database, key and code rollback on failure. API queue tested for platform administrators, viewers and stale commits on SQLite and PostgreSQL. Updates page checked in the browser with simulated status. Not yet run against a real Docker host, PostgreSQL pg_dump/psql restore or Helm. Helm and Windows installs are not supported. See [update guide](docs/updates.md)|
|Cisco Catalyst 9800 wireless controllers, AP join records, client counts and migration 003|Read-only IOS XE 17.12.1 model paths tested with sanitized HTTP fixtures. SQLite and PostgreSQL upgrades and headless browser enrollment tested. Controller lab checks pending. See [setup and limits](docs/administration.md#cisco-catalyst-9800)|
|C9800 access point details and migration 004|Associated clients, SSIDs, RSSI and channel utilization with synthetic RESTCONF responses. Tested encrypted report replacement, scope restrictions, viewer masking and desktop and mobile detail panels. Lab confirmation pending. See [collection limits](docs/administration.md#access-point-details)|
|C9800 client details and migration 005|Hostname, IP binding, current AP, association history and 24-hour RSSI trends. Tested with sanitized RESTCONF fixtures, isolated SQLite and PostgreSQL, and Edge. Includes site and organization restrictions, expiry, roaming and missing data. [Lab checks pending](docs/administration.md#wireless-client-details)|
|Switch interface search, link filters and port history|Browser checks cover interface selection, filtering and observed link, speed and VLAN changes across simulated polls. Read-only.|
|[Windows site service and installer](docs/windows-connector.md)|Standalone x64 MSI, automatic LocalService startup, configuration menu, certificate and hostname check, and outbound TCP 443. The Windows workflow runs service installation and removal on an isolated runner. Physical site rollout and code signing pending.|
|[Remote site connectors](docs/connectors.md), migration 009|Opt-in outbound mutual TLS on TCP 443. Loopback lab with a simulated Nexus poll, wizard identity check, reconnection, replay protection, failover leases and revocation. Browser checks cover pairing and restoring local monitoring. Physical site, image and WAN validation pending.|
|Organizations, sites, membership grants, scoped administration, collector routing, upgrade from schema 001|Exercised on SQLite and PostgreSQL. Browser checks cover site assignment, enrollment and organization switching|
|Sign-in, first enrollment, audit log, path-prefixed deployment|Exercised in headless Edge with an isolated API and SQLite|
|[Switch enrollment wizard](docs/administration.md#add-switches)|All five switch profiles registered through the browser against an isolated API. Checks include review, invalid IPv4, repeat entry, credential clearing and mobile simulation. Hardware polling remains unverified.|
|[Pre-enrollment connection test](docs/administration.md#connection-checks), migration 008|Identity checks for all five switch profiles, encrypted single-use requests, missing fields, scope and credential rejection tested in isolation. Physical hardware verification pending.|
|Offline demo, site filters, interface inventory, command palette, two-row switch faces with numbered jacks and optical banks|Tested with simulated devices in desktop and mobile layouts|
|Dashboard status, polling activity, 15-second refresh, sortable tables and fullscreen|Implemented. No physical switch validation|
|Console links, whole-row selection, refresh backoff and offline notice|Implemented in the browser only. The URL hash restores the organization, page, site, filters, sort, open device and selected port after a reload or shared link, and Back and Forward move between pages. Failed refreshes back off to 30, 60 and 120 seconds with a retry action. Checked manually in the offline demo. Automated browser coverage pending|
|Compose, PostgreSQL, Kubernetes, Helm|Compose configuration, Helm lint and template rendering checked. Image and cluster runtime verification outstanding|
|Hardware health, counters, topology, endpoints, alerts, assurance, distributed operations|Planned|
|Guided vPC setup and ChangeGuard preview|Scoped dual-peer plans, conflict checks, 60-second rehearsal expiry and audit tested with SQLite, PostgreSQL and browser fixtures. [Lab-only native replacement](docs/vpc.md) exercised with simulated SSH replies. No physical timer or recovery validation. Disabled by default.|
|Routing and migration 007|Optional release-specific monitors, two normalized snapshots, protocol views, peer details, route lookup and troubleshooting. Sanitized fixtures only. [Coverage and limits](docs/routing.md)|
|Switch configuration and remote console|Reviewable Nexus and Catalyst plans and grant-gated interactive SSH in the switch detail panel. Browser checks cover terminal resizing and refresh continuity. Browser and mock SSH checks include selected ports, ticket reuse, denied access and revocation. Manual changes have no automated rollback. Physical validation pending.|
|General configuration management, vPC adoption, downstream vPCs and EVPN/VXLAN orchestration|Planned|
|Automatic protocol fallback, DME, SNMP, XML, unattended general configuration, untrusted remote collectors|Unsupported in this build|

## Physical validation matrix
No physical device has been validated. All collection profiles are monitoring only. The following matrix covers Nexus switches. For Catalyst 9800, confirm the installed models, read permissions, counts, AP join records, station bindings, RSSI and mobility events on a lab controller before deployment.

|Priority|Target|Release gates|
|---|---|---|
|1|3172PQ|Check installed image support first. Capture sanitized success and denial results for supported 7.x and 9.3.x images|
|2|Other 3000 and 3100|Verify per SKU and release|
|3|9000, 9300, 9500, 9000v|Check supported 9.3.x and 10.x images independently|
|4|5000, 5600, 6000, 7000, 7700|Confirm NX-API HTTPS availability before any tests|

The [Nexus 3000 sandbox guide](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus3000/sw/programmability/93x/guide/b-cisco-nexus-3000-series-nx-os-programmability-guide-93x/b-cisco-nexus-3000-series-nx-os-programmability-guide-93x_chapter_0100101.html) describes structured CLI limitations. Cross-family examples establish a candidate response shape only.
