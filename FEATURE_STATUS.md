# Feature status
|Scope|Evidence|
|---|---|
|Accounts, roles, sessions, audit, inventory, migrations, polling activity query|Exercised with isolated SQLite and PostgreSQL databases|
|NX-API CLI, show version, show interface status, poll history and leases|Tested with simulated devices only|
|Arista EOS eAPI, IOS XE RESTCONF, SONiC OpenConfig RESTCONF, classic Catalyst IOS SSH exec|Read-only polling with synthetic HTTP or SSH fixtures. See [profile limitations](docs/administration.md)|
|Cisco Catalyst 9800 wireless controllers, AP join records, client counts and migration 003|Read-only IOS XE 17.12.1 model paths tested with sanitized HTTP fixtures. SQLite and PostgreSQL upgrades and headless browser enrollment tested. Controller lab checks pending. See [setup and limits](docs/administration.md#cisco-catalyst-9800)|
|C9800 access point details and migration 004|Associated clients, SSIDs, RSSI and channel utilization with synthetic RESTCONF responses. Tested encrypted report replacement, scope restrictions, viewer masking and desktop and mobile detail panels. Lab confirmation pending. See [collection limits](docs/administration.md#access-point-details)|
|C9800 client details and migration 005|Hostname, IP binding, current AP, association history and 24-hour RSSI trends. Tested with sanitized RESTCONF fixtures, isolated SQLite and PostgreSQL, and Edge. Includes site and organization restrictions, expiry, roaming and missing data. [Lab checks pending](docs/administration.md#wireless-client-details)|
|Switch interface search, link filters and port history|Browser checks cover interface selection, filtering and observed link, speed and VLAN changes across simulated polls. Read-only.|
|Organizations, sites, membership grants, scoped administration, collector routing, upgrade from schema 001|Exercised on SQLite and PostgreSQL. Browser checks cover site assignment, enrollment and organization switching|
|Sign-in, first enrollment, audit log, path-prefixed deployment|Exercised in headless Edge with an isolated API and SQLite|
|Local read-only demo, site filters, interface inventory, command palette, two-row switch faces with numbered jacks and optical banks|Tested with simulated devices in desktop and mobile layouts|
|Dashboard status, polling activity, 15-second refresh, sortable tables and fullscreen|Implemented. No physical switch validation|
|Compose, PostgreSQL, Kubernetes, Helm|Compose configuration, Helm lint and template rendering checked. Image and cluster runtime verification outstanding|
|Hardware health, counters, topology, endpoints, alerts, assurance, distributed operations|Planned|
|Guided vPC setup and ChangeGuard preview|Scoped dual-peer plans, conflict checks, 60-second rehearsal expiry and audit tested with SQLite, PostgreSQL and browser fixtures. [Lab-only native replacement](docs/vpc.md) exercised with simulated SSH replies. No physical timer or recovery validation. Disabled by default.|
|General configuration management, browser SSH, vPC adoption, downstream vPCs and EVPN/VXLAN orchestration|Planned|
|Automatic protocol fallback, DME, SNMP, XML, configuration management, untrusted remote collectors|Unsupported in this build|

## Physical validation matrix
No physical device has been validated. All collection profiles are monitoring only. The following matrix covers Nexus switches. For Catalyst 9800, confirm the installed models, read permissions, counts, AP join records, station bindings, RSSI and mobility events on a lab controller before deployment.

|Priority|Target|Release gates|
|---|---|---|
|1|3172PQ|Check installed image support first. Capture sanitized success and denial results for supported 7.x and 9.3.x images|
|2|Other 3000 and 3100|Verify per SKU and release|
|3|9000, 9300, 9500, 9000v|Check supported 9.3.x and 10.x images independently|
|4|5000, 5600, 6000, 7000, 7700|Confirm NX-API HTTPS availability before any tests|

The [Nexus 3000 sandbox guide](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus3000/sw/programmability/93x/guide/b-cisco-nexus-3000-series-nx-os-programmability-guide-93x/b-cisco-nexus-3000-series-nx-os-programmability-guide-93x_chapter_0100101.html) describes structured CLI limitations. Cross-family examples establish a candidate response shape only.
