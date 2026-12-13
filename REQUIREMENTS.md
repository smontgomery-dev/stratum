# STRATUM
## Enterprise Network Management, Visibility, Automation, and Fabric Orchestration Platform

### 1. Project Objective

Build a production-grade, enterprise-class, self-hosted network management and orchestration platform called Stratum.

Stratum should provide a centralized management plane for enterprise and data center switching infrastructure, initially focusing on Cisco Nexus switches running standalone NX-OS.

The application should combine the functionality and usability of:

- Cisco Meraki Dashboard
- Cisco Nexus Dashboard
- Cisco Nexus Dashboard Fabric Controller
- Ubiquiti UniFi Network
- Unimus
- Auvik
- Enterprise network monitoring and observability platforms

The application must be capable of monitoring, configuring, troubleshooting, auditing, and orchestrating an entire switching infrastructure from a single modern web interface.

This must be a functional application, not merely a visual prototype or monitoring dashboard.

Design the application to eventually support multiple networking vendors without requiring a fundamental architectural redesign.

Stratum must operate entirely on-premises without requiring an external cloud service, subscription, or internet connection for normal operation.

---

### 2. Application Branding and User Interface

Application name: Stratum

Design a premium, modern enterprise network operations interface.

Use the following color palette:

- Primary background: #0B0D10
- Secondary background: #14171C
- Card background: #1C2026
- Primary orange: #FF7900
- Secondary orange: #FF9500
- Yellow accent: #FFD43B
- Primary text: #F1F3F5
- Secondary text: #9CA3AF
- Healthy status: Green
- Warning status: Yellow
- Critical status: Red
- Offline status: Gray

The interface should be predominantly black and dark gray, with orange accents and selective use of yellow.

Use existing Stratum branding assets within the repository if available.

Design requirements:

- Dark mode by default.
- Collapsible navigation sidebar.
- Responsive interface.
- Interactive graphs and charts.
- Real-time status updates.
- Modern data tables.
- Global search.
- Command palette.
- Customizable dashboards.
- Drag-and-drop dashboard widgets.
- Contextual configuration panels.
- Site and organization selectors.
- Full-screen NOC display mode.
- Consistent status indicators.
- Minimal unnecessary animations.
- High information density without visual clutter.

The interface should feel comparable to a commercial enterprise networking product.

Do not copy another vendor's branding or proprietary interface assets.

---

### 3. Recommended Application Architecture

Use a modular, API-first, container-native architecture.

Preferred technology stack:

Frontend:
- React
- TypeScript
- Vite
- Tailwind CSS
- shadcn/ui
- Apache ECharts for analytics
- Cytoscape.js for topology visualization
- xterm.js for browser-based SSH sessions

Backend:
- Python
- FastAPI
- Pydantic
- SQLAlchemy
- Alembic
- Asynchronous HTTP clients
- AsyncSSH
- Background task workers

Data and infrastructure:
- PostgreSQL for application data.
- TimescaleDB for historical network telemetry.
- Redis for caching, distributed locking, and background job coordination.
- S3-compatible object storage as an optional configuration archive backend.
- WebSockets for real-time updates.
- OpenTelemetry for application observability.
- Prometheus-compatible application metrics.

Use stable, mutually compatible dependency versions.

Implement clear service boundaries between:

- Web frontend
- API backend
- Device polling workers
- Configuration orchestration workers
- Automation workers
- Telemetry collectors
- Syslog collectors
- SSH session gateway
- Alerting engine
- Database
- Cache and task coordination

Avoid unnecessary microservice complexity while maintaining the ability to independently scale resource-intensive services.

Generate comprehensive OpenAPI documentation.

---

### 4. Deployment and Infrastructure Requirements

The application must support both Docker and Kubernetes.

Docker deployment:

- Docker Compose.
- Persistent storage.
- Automatic database initialization and migrations.
- Container health checks.
- Automatic restart policies.
- Configurable environment variables.
- Reverse proxy compatibility.
- HTTPS support.
- Straightforward backup and restoration.
- Single-command deployment.

The initial deployment should be achievable with:

```bash
docker compose up -d
```

Kubernetes deployment:

- Helm chart.
- Kubernetes deployment manifests.
- ConfigMaps and Secrets.
- Persistent volume support.
- Horizontal Pod Autoscaling.
- Resource requests and limits.
- Readiness, startup, and liveness probes.
- Pod disruption budgets.
- Network policies.
- Ingress support.
- TLS certificate integration.
- Configurable storage classes.
- Anti-affinity and topology spread constraints.
- Support for external PostgreSQL and Redis services.
- Support for highly available database deployments.

Ensure multiple application replicas do not cause duplicate polling, duplicate configuration changes, or duplicate alert notifications.

Use distributed locking, durable job state, and idempotent processing.

The application must support both small single-server deployments and highly available enterprise Kubernetes deployments.

---

### 5. Cisco Nexus Native API Integration

The primary management mechanism must be Cisco NX-API over HTTPS.

Support:

- NX-API CLI.
- NX-API REST/DME where supported.
- Structured JSON responses.
- XML responses where necessary.
- Text output parsing when structured output is unavailable.
- SSH fallback.
- Optional SNMPv3.
- Optional model-driven streaming telemetry.
- Optional NETCONF and RESTCONF where supported by the device.

Prioritize native APIs rather than relying exclusively on SNMP.

Create a robust vendor driver abstraction layer.

Each driver should implement standardized methods for:

- Device discovery.
- Authentication.
- Capability detection.
- Hardware inventory.
- Interface collection.
- Neighbor discovery.
- Configuration collection.
- Configuration validation.
- Configuration deployment.
- Rollback.
- Routing information.
- Layer 2 forwarding information.
- Fabric health.
- Operational diagnostics.

Initially support:

- Cisco Nexus 3000 Series.
- Cisco Nexus 3100 Series.
- Cisco Nexus 5000 and 5600 Series where technically supported.
- Cisco Nexus 6000 Series where technically supported.
- Cisco Nexus 7000 and 7700 Series where technically supported.
- Cisco Nexus 9000 Series.
- Cisco Nexus 9300 Series.
- Cisco Nexus 9500 Series.
- Cisco Nexus 9000v.

Include compatibility testing for older NX-OS releases, especially 7.x and 9.3.x, alongside newer 10.x releases.

Explicitly prioritize compatibility with Cisco Nexus 3172PQ switches.

Do not assume that every switch supports every API, protocol, command, or fabric feature.

Build a dynamic capability detection system based on:

- Hardware model.
- NX-OS release.
- Enabled features.
- Available APIs.
- Supported commands.
- Hardware limitations.
- Relevant licensing information where discoverable.

Unsupported functionality must be clearly identified in the interface rather than generating misleading results.

Design future drivers for Arista EOS, Cisco Catalyst IOS-XE, Juniper Junos, and other enterprise platforms.

---

### 6. Device Onboarding and Discovery

Implement a comprehensive onboarding workflow.

Allow administrators to add devices using:

- Individual management IP addresses.
- Hostnames.
- CSV imports.
- IP address ranges.
- CIDR network discovery.
- CDP neighbor discovery.
- LLDP neighbor discovery.
- Existing device inventory imports.

Automatically collect:

- Hostname.
- Management IP address.
- Manufacturer.
- Hardware model.
- Serial number.
- NX-OS version.
- System uptime.
- Chassis information.
- Modules and line cards.
- Power supplies.
- Fan status.
- Temperature sensors.
- CPU utilization.
- Memory utilization.
- Interface inventory.
- Available licenses.
- Enabled features.
- Device capabilities.
- Discovered neighboring devices.

Provide a connection testing wizard that verifies API access, certificate trust, authentication, permissions, and supported features.

New devices must be onboarded in read-only mode by default.

Configuration management must require explicit authorization.

Discovery must be limited to administrator-defined network scopes.

---

### 7. Global Network Dashboard

Create a centralized network overview comparable to Meraki Dashboard.

Display:

- Total managed switches.
- Online and offline devices.
- Critical device alerts.
- Network health score.
- Active sites.
- Active ports.
- Inactive ports.
- Administratively disabled ports.
- Connected endpoints.
- Aggregate network throughput.
- Top bandwidth-consuming switches.
- Top bandwidth-consuming interfaces.
- Devices with elevated CPU utilization.
- Devices with elevated memory utilization.
- Interface errors and discards.
- Temperature warnings.
- Hardware failures.
- vPC health.
- BGP neighbor health.
- EVPN fabric health.
- Configuration compliance.
- Recent configuration changes.
- Configuration drift.
- Backup status.
- Recent automation jobs.

Support historical reporting for:

- Last hour.
- Last 24 hours.
- Last 7 days.
- Last 30 days.
- Last 90 days.
- Custom time ranges.

Allow administrators to drill down from every metric into the associated device, interface, endpoint, or event.

Clearly indicate data freshness, collection errors, and unavailable metrics.

---

### 8. Interactive Switch Management

Build a graphical representation of each physical switch, similar to the UniFi switch management interface.

Generate model-specific front-panel layouts using structured hardware definitions.

Display:

- Ethernet interfaces.
- SFP and SFP+ interfaces.
- SFP28 interfaces.
- QSFP and QSFP28 interfaces.
- Higher-speed interfaces where applicable.
- Management interfaces.
- Breakout interfaces.
- Modular line cards.
- Port-channel memberships.
- Port speed.
- Link state.
- Administrative state.

Use visual indicators to identify:

- Active ports.
- Disconnected ports.
- Disabled ports.
- Trunk ports.
- Access ports.
- Routed ports.
- Port-channel members.
- vPC members.
- Error-disabled ports.
- High-utilization ports.
- Interfaces experiencing errors.
- Fabric uplinks.

Hovering over an interface should display relevant operational information.

Selecting an interface should open a detailed management panel.

Support both individual and bulk interface configuration.

Configuration options should include:

- Interface description.
- Administrative enable or disable.
- Access VLAN.
- Native VLAN.
- Allowed VLANs.
- Trunk mode.
- Access mode.
- Layer 3 routed mode.
- MTU.
- Speed and duplex where applicable.
- LACP.
- Port-channel membership.
- Spanning-tree port type.
- BPDU Guard.
- Root Guard.
- Storm control.
- LLDP.
- CDP.
- QoS.
- IP addressing.
- VRF assignment.
- Port security where supported.
- Interface-specific ACLs.
- Port mirroring and SPAN.

Every configuration change must integrate with ChangeGuard.

---

### 9. Advanced Port Analytics

Create a dedicated Port Analytics section providing enterprise-level interface visibility.

Collect and retain:

- Administrative status.
- Operational status.
- Negotiated link speed.
- Inbound throughput.
- Outbound throughput.
- Interface utilization percentage.
- Bytes transmitted.
- Bytes received.
- Packets transmitted.
- Packets received.
- CRC errors.
- Input errors.
- Output errors.
- Packet drops.
- Interface discards.
- Interface resets.
- Link flaps.
- Last observed link-state change.
- MAC address counts.
- Connected neighbors.
- VLAN membership.
- Port-channel membership.
- Optical transceiver information.
- Optical transmit and receive power where supported.

Provide historical port usage analytics.

Categorize interfaces as:

- Currently active.
- Connected but idle.
- Recently active.
- Unused for 7 days.
- Unused for 30 days.
- Unused for 90 days.
- Administratively disabled.
- Potentially abandoned.
- Frequently flapping.
- Oversubscribed.
- Experiencing physical-layer errors.

Make idle thresholds configurable.

Handle counter resets, rollover, missing samples, and device reboots correctly.

Generate capacity planning reports showing:

- Available switch ports.
- Used switch ports.
- Port utilization by switch.
- Port utilization by site.
- Port utilization by interface speed.
- Available uplink capacity.
- Available 10Gb, 25Gb, 40Gb, and 100Gb interfaces.
- Potential switch consolidation opportunities.

Do not classify a port as unused solely because its current operational state is down.

Use historical observations and clearly display the observation period.

---

### 10. Endpoint and Client Visibility

Implement a client visibility system similar to Meraki's client dashboard.

Correlate:

- MAC address tables.
- ARP tables.
- IPv6 neighbor tables.
- LLDP information.
- CDP information.
- Interface information.
- VLAN membership.
- VRF membership.
- Optional DHCP integrations.
- Optional DNS integrations.

For each discovered endpoint, display:

- MAC address.
- Known IP addresses.
- Hostname where available.
- Manufacturer inferred from OUI.
- Connected switch.
- Connected interface.
- VLAN.
- VRF.
- First seen.
- Last seen.
- Historical switch and port movements.
- Current connection status.
- Associated network topology.
- Available traffic analytics.

Distinguish directly connected endpoints from MAC addresses learned through trunks, port channels, downstream switches, or VXLAN fabrics.

Track MAC address movement between switches.

Generate alerts for:

- Unexpected endpoint movement.
- MAC flapping.
- New endpoints.
- Duplicate IP addresses where evidence supports the conclusion.
- Unauthorized network devices.
- Unexpected VLAN changes.

Do not fabricate per-client bandwidth information from aggregate port counters.

When supported, use optional flow collection or other authoritative telemetry to provide accurate per-client traffic analytics.

---

### 11. Dynamic Network Topology Mapping

Build a fully interactive network topology engine.

Automatically discover network relationships using:

- CDP.
- LLDP.
- Interface information.
- MAC address tables.
- ARP tables.
- Port-channel memberships.
- vPC relationships.
- Spanning-tree information.
- Routing neighbor relationships.
- EVPN/VXLAN information.

Support multiple topology views:

1. Physical topology.
2. Logical Layer 2 topology.
3. Layer 3 routing topology.
4. VLAN topology.
5. VRF topology.
6. vPC topology.
7. EVPN/VXLAN fabric topology.
8. Spine-leaf topology.
9. Multi-site topology.
10. Endpoint connectivity topology.

Display links with:

- Interface identifiers.
- Link speed.
- Current throughput.
- Utilization.
- Error rates.
- Operational state.
- Port-channel membership.
- Redundancy status.

Visualize:

- Failed links.
- Offline devices.
- Redundant links.
- Single points of failure.
- Spanning-tree blocked links.
- Degraded port channels.
- Failed vPC peer links.
- Routing adjacency failures.
- VXLAN tunnel failures.

Allow administrators to:

- Drag and reposition devices.
- Save custom layouts.
- Group devices by location.
- Collapse and expand sites.
- Filter by VLAN or VRF.
- Filter by device role.
- Search for endpoints.
- Select devices and links.
- Open device management panels directly from the topology.
- Export topology diagrams.

Distinguish discovered relationships from inferred relationships and manually defined relationships.

Maintain historical topology snapshots for troubleshooting and change analysis.

---

### 12. vPC and High-Availability Orchestration

Build a graphical vPC configuration wizard that makes Cisco Nexus vPC configuration significantly easier.

The experience should provide the simplicity of UniFi while preserving the advanced configuration capabilities of NX-OS.

Allow administrators to:

- Select two compatible Nexus switches.
- Create or adopt an existing vPC domain.
- Configure vPC domain IDs.
- Configure peer keepalive interfaces.
- Configure peer keepalive VRFs.
- Configure peer keepalive addresses.
- Configure peer links.
- Configure LACP.
- Configure peer-switch.
- Configure peer-gateway.
- Configure role priorities.
- Configure system priorities.
- Configure auto-recovery.
- Configure delay restore.
- Configure supported ARP and neighbor synchronization.
- Configure downstream vPC port channels.
- Configure VLANs and trunk settings.

Provide automatic pre-deployment validation.

Detect:

- VLAN mismatches.
- Native VLAN mismatches.
- MTU mismatches.
- LACP mismatches.
- vPC consistency failures.
- Type-1 consistency failures.
- Type-2 consistency failures.
- Peer keepalive failures.
- Peer-link failures.
- Orphan ports.
- Suspended interfaces.
- Degraded port channels.
- Asymmetric configurations.
- Dual-active risk.
- Spanning-tree inconsistencies.

Provide a dedicated vPC health dashboard showing:

- Primary and secondary roles.
- Peer-link health.
- Keepalive health.
- Active VLANs.
- Individual vPC member status.
- Consistency status.
- Redundancy status.
- Peer-link utilization.
- Recent failover events.

Every multi-device vPC configuration change must use a coordinated deployment plan.

Never blindly push identical configurations to both peers.

Support safe deployment sequencing, validation between stages, and recovery procedures.

---

### 13. EVPN/VXLAN Fabric Orchestration

Build an advanced fabric management module for supported Cisco Nexus platforms.

Support brownfield adoption and greenfield fabric creation.

Allow administrators to define:

- Fabrics.
- Sites.
- Spine switches.
- Leaf switches.
- Border leaf switches.
- Route reflectors.
- VTEPs.
- vPC VTEPs.
- VRFs.
- Tenants.
- Layer 2 VNIs.
- Layer 3 VNIs.
- VLAN-to-VNI mappings.
- Anycast gateways.
- Route targets.
- Route distinguishers.
- Loopback interfaces.
- Underlay interfaces.
- IP address pools.
- Autonomous system numbers.

Support underlay orchestration using compatible designs involving:

- OSPF.
- IS-IS.
- eBGP.
- ECMP.

Support overlay orchestration involving:

- MP-BGP EVPN.
- NVE interfaces.
- Ingress replication.
- Multicast-based replication where supported.
- Distributed anycast gateways.
- EVPN route advertisement.
- Symmetric IRB.
- Supported multi-site EVPN architectures.

Implement an interactive fabric creation wizard.

The wizard should:

1. Select compatible switches.
2. Assign fabric roles.
3. Define the underlay.
4. Define the overlay.
5. Allocate infrastructure addresses.
6. Define BGP parameters.
7. Configure tenants and VRFs.
8. Define networks and VNIs.
9. Validate the proposed topology.
10. Generate device-specific configurations.
11. Present configuration differences.
12. Create a coordinated deployment plan.
13. Execute only after authorization.
14. Perform post-deployment validation.

Provide fabric-wide visibility into:

- BGP EVPN neighbor status.
- Underlay routing adjacency status.
- NVE peer status.
- VNI operational state.
- EVPN route counts.
- EVPN route types where available.
- MAC/IP advertisements.
- VTEP reachability.
- Anycast gateway consistency.
- Route target consistency.
- VLAN-to-VNI consistency.
- Overlay and underlay failures.
- MAC mobility.
- Route convergence events.

Provide tenant provisioning workflows that can deploy networks across selected leaf switches.

Do not assume legacy Nexus platforms support modern VXLAN or EVPN functionality.

Gate all orchestration behind the platform capability engine.

---

### 14. Layer 2 and Layer 3 Network Management

Create centralized management pages for:

Layer 2:
- VLANs.
- Trunks.
- Access interfaces.
- Spanning tree.
- MST where supported.
- Rapid PVST where supported.
- Port channels.
- LACP.
- MAC address tables.
- Private VLANs where supported.

Layer 3:
- VRFs.
- Switch virtual interfaces.
- Routed interfaces.
- Static routes.
- IPv4 and IPv6 routing.
- OSPF.
- BGP.
- IS-IS where supported.
- HSRP.
- VRRP where supported.
- Route maps.
- Prefix lists.
- IP access lists.
- DHCP relay.
- Multicast routing where supported.

Provide network-wide visibility into:

- Routing tables.
- Routing neighbors.
- Advertised prefixes.
- Received prefixes.
- Route changes.
- ECMP paths.
- First-hop redundancy protocol state.
- Spanning-tree root bridges.
- Blocked interfaces.
- VLAN propagation.
- Gateway reachability.

Allow administrators to create reusable configuration templates for these features.

---

### 15. Stratum ChangeGuard

Develop a major application component called ChangeGuard.

ChangeGuard is the centralized safety, validation, auditing, and configuration protection engine.

All configuration changes initiated through Stratum must pass through ChangeGuard unless an explicitly authorized emergency workflow is used.

Implement the following change lifecycle:

1. Change request creation.
2. Device capability validation.
3. Current configuration retrieval.
4. Proposed configuration generation.
5. Configuration diff generation.
6. Risk assessment.
7. Dependency analysis.
8. Pre-change operational health checks.
9. Approval workflow.
10. Configuration backup.
11. Native device checkpoint creation where supported.
12. Coordinated deployment.
13. Post-change validation.
14. Rollback or recovery if required.
15. Final audit record.

Implement a side-by-side configuration comparison interface.

Highlight:

- Added configuration.
- Removed configuration.
- Modified configuration.
- Affected interfaces.
- Affected VLANs.
- Affected routing protocols.
- Affected VRFs.
- Affected vPC domains.
- Potential management connectivity loss.
- Potential production traffic disruption.

Risk classifications:

- Informational.
- Low.
- Medium.
- High.
- Critical.

High-risk configuration changes should include:

- Management IP changes.
- Management VRF changes.
- Authentication changes.
- AAA changes.
- Default route changes.
- Peer-link modifications.
- Routing process modifications.
- Fabric uplink modifications.
- Trunk VLAN removal.
- MTU modifications.
- Spanning-tree root changes.
- ACL changes affecting management access.

Provide configurable approval requirements.

Support native NX-OS checkpoints and rollback when available.

Never claim that a multi-device operation is globally atomic.

Track each device's deployment state independently and implement coordinated recovery workflows.

If connectivity is lost during a configuration change, enter a clear uncertain-state or recovery-required status rather than assuming success.

Support out-of-band management integrations where available.

Configuration changes must not be automatically written to startup configuration until required validation has completed, according to administrator policy.

---

### 16. Configuration Backup and Version Control

Implement configuration management inspired by Unimus.

Automatically collect:

- Running configuration.
- Startup configuration.
- Relevant operational configuration snapshots.
- Device inventory information.

Support:

- Scheduled configuration backups.
- Manual backups.
- Pre-change backups.
- Post-change backups.
- Configuration history.
- Side-by-side diffs.
- Unified text diffs.
- Configuration restoration.
- Configuration export.
- Configurable retention.
- Backup integrity verification.
- Optional private Git repository integration.

Detect configuration changes made outside of Stratum.

Generate alerts identifying:

- Affected device.
- Detection time.
- Previous configuration.
- New configuration.
- Modified configuration sections.
- Associated user identity when authoritative accounting information is available.

Never falsely attribute an externally detected change to a specific user without supporting evidence.

Encrypt sensitive configuration backups.

Restrict access to configuration secrets through RBAC.

---

### 17. Browser-Based SSH Terminal

Implement a fully interactive browser-based SSH terminal using xterm.js and a backend SSH gateway.

Allow administrators to open a switch CLI directly from:

- Device inventory.
- Switch management pages.
- Topology maps.
- Troubleshooting pages.
- ChangeGuard workflows.

Support:

- Interactive NX-OS command-line sessions.
- Multiple terminal tabs.
- Split terminal views.
- Copy and paste.
- Terminal resizing.
- ANSI color support.
- Command history.
- Session timeouts.
- SSH host-key verification.
- Session auditing.
- Configurable terminal recording.
- Read-only troubleshooting roles where enforceable.
- Privileged configuration sessions.

The SSH gateway must only connect to authorized, registered devices.

Never expose device credentials to the browser.

Provide two CLI operation modes:

Managed Command Mode:
- Commands are submitted through Stratum.
- Configuration commands are reviewed and validated by ChangeGuard.
- Commands can be scheduled or approved.
- Pre-change and post-change verification is available.

Interactive SSH Mode:
- Provides a real interactive terminal.
- Requires appropriate RBAC permissions.
- Privileged sessions require explicit authorization.
- Capture pre-session and post-session configuration snapshots where configured.
- Detect configuration changes after the session.

Clearly explain that raw interactive SSH sessions cannot guarantee the same command validation and rollback protections as managed configuration workflows.

Do not rely on simplistic command filtering as a security boundary.

Support device-side AAA and TACACS+ command authorization where available.

---

### 18. Network Automation Engine

Develop a centralized network automation engine.

Support:

- Configuration templates.
- Jinja2 templating with restricted execution.
- Reusable automation workflows.
- Multi-device configuration deployment.
- Scheduled automation.
- Conditional automation.
- Event-driven automation.
- Bulk interface changes.
- Bulk VLAN deployments.
- Configuration compliance checks.
- Automated backups.
- Automated diagnostics.
- Device provisioning.
- Standardized configuration enforcement.

Allow administrators to create reusable deployment groups based on:

- Organization.
- Site.
- Fabric.
- Device model.
- Firmware version.
- Device role.
- Tags.
- Custom attributes.

Examples of automation workflows:

- Deploy a new VLAN to selected switches.
- Update NTP servers across an organization.
- Standardize DNS configuration.
- Update syslog destinations.
- Deploy SNMPv3 configurations.
- Configure a new vPC downstream connection.
- Disable approved unused switch ports.
- Collect troubleshooting commands from multiple switches.
- Validate configuration standards.
- Detect spanning-tree inconsistencies.
- Validate vPC configuration.
- Provision an EVPN tenant.

Automation must support dry runs, approval workflows, maintenance windows, staged deployments, concurrency limits, failure thresholds, and cancellation.

No event-driven automation should make production configuration changes unless explicitly enabled and approved by an administrator.

---

### 19. Centralized Logging and Event Management

Build an integrated logging and event management platform.

Support collection of:

- Cisco NX-OS syslog.
- Application logs.
- Authentication events.
- Configuration change events.
- Automation job events.
- Interface status events.
- Routing protocol events.
- Hardware health events.
- vPC events.
- EVPN/VXLAN events.
- Optional SNMP traps.

Provide configurable UDP, TCP, and TLS syslog listeners where supported.

Create a searchable log explorer with:

- Full-text search.
- Device filtering.
- Site filtering.
- Severity filtering.
- Event category filtering.
- Time range filtering.
- Saved searches.
- Live log streaming.
- Log export.

Correlate related events into incidents.

For example:

A failed uplink, followed by a routing adjacency failure and VTEP reachability loss, should be displayed as potentially related events rather than unrelated alerts.

Provide incident timelines and links to affected network topology.

Implement configurable retention and storage limits.

Preserve original event timestamps and collector receipt timestamps.

Clearly identify uncertain event correlations.

---

### 20. Network Assurance and Advanced Analytics

Implement a proactive network assurance engine.

Identify:

- Persistent interface errors.
- Increased packet loss.
- Excessive packet discards.
- Link instability.
- Bandwidth saturation.
- CPU and memory exhaustion.
- Hardware degradation.
- Optical signal degradation.
- Port-channel imbalance.
- Routing instability.
- BGP neighbor flapping.
- Spanning-tree topology changes.
- Configuration drift.
- Fabric inconsistencies.
- Missing redundancy.
- Potential single points of failure.

Implement historical baselines and statistical anomaly detection.

Provide:

- Capacity planning reports.
- Interface bandwidth forecasts.
- Port exhaustion forecasts.
- Device availability reports.
- Network health trends.
- Site availability reports.
- Configuration compliance reports.
- Fabric reliability reports.

Use transparent, explainable health scoring.

Do not require an external AI service.

Optionally allow integration with self-hosted AI services in the future for troubleshooting assistance and log summarization.

Any AI-generated recommendation must be advisory by default and must not bypass ChangeGuard.

---

### 21. End-to-End Network Path Visibility

Create a troubleshooting tool called Path Explorer.

Allow administrators to enter:

- Source IP address.
- Destination IP address.
- Source MAC address.
- Destination MAC address.
- VLAN.
- VRF.
- Source switch.
- Destination switch.

Attempt to reconstruct the forwarding path using available:

- MAC address tables.
- ARP and neighbor tables.
- Routing tables.
- Forwarding tables.
- LLDP/CDP topology.
- Port-channel information.
- ECMP next hops.
- EVPN route information.
- VTEP information.

Display potential forwarding paths visually.

Identify:

- Expected switch hops.
- VLAN transitions.
- Layer 3 gateways.
- VRF boundaries.
- VXLAN encapsulation points.
- Remote VTEPs.
- Potential redundant paths.
- Unreachable destinations.
- Inconsistent forwarding information.

Support authorized active diagnostics such as ping and traceroute sourced from supported switches.

Distinguish verified observations from inferred forwarding paths.

Do not claim exact packet-level visibility where the available telemetry cannot establish it.

---

### 22. Security and Authentication

Design Stratum with enterprise security as a foundational requirement.

Support:

- Local authentication.
- OpenID Connect.
- SAML 2.0.
- LDAP and Active Directory integration.
- Microsoft Entra ID integration.
- MFA through supported identity providers.
- Local MFA where implemented.
- Role-based access control.
- Scoped device access.
- Scoped site access.
- Organization isolation.
- API service accounts.
- Expiring API tokens.
- Session expiration.
- Administrative audit logs.

Default roles:

- Super Administrator.
- Organization Administrator.
- Network Administrator.
- Network Engineer.
- Network Operator.
- Security Auditor.
- Read-Only Viewer.
- Automation Service Account.

Provide granular permissions for:

- Device viewing.
- Device onboarding.
- Configuration management.
- Configuration backup access.
- Configuration restoration.
- Automation execution.
- Change approval.
- Privileged SSH access.
- Log access.
- Credential management.

Store device credentials using envelope encryption with a securely managed master key.

Support optional integration with enterprise secrets management solutions.

Use:

- TLS certificate verification by default.
- Configurable private certificate authorities.
- SSH host-key verification.
- CSRF protection.
- Secure cookies.
- Content Security Policy.
- Rate limiting.
- Input validation.
- WebSocket authorization.
- Protection against command injection.
- Protection against server-side request forgery.
- Secure dependency management.
- Database tenant isolation.
- Sensitive information redaction.

Never hardcode default production passwords or encryption keys.

Never log plaintext device credentials.

Maintain separate read-only polling credentials and configuration credentials where supported.

Support scoped credential profiles.

---

### 23. Organizations, Sites, and Distributed Collectors

Design the application to support multiple organizations and sites.

Hierarchy:

Organization → Site → Fabric → Device → Interface

Support:

- Multiple data centers.
- Multiple campus locations.
- Branch offices.
- Colocation facilities.
- Separate customer environments.
- Overlapping private IP address spaces.
- Site-specific credential profiles.
- Site-specific administrators.

Build an optional lightweight remote collector service.

Remote collectors should:

- Poll local switches using native APIs.
- Establish authenticated, encrypted connections to the central Stratum instance.
- Support outbound-only connectivity.
- Buffer telemetry during temporary connectivity failures.
- Report collector health.
- Perform scoped automation jobs.
- Support remote SSH gateway functionality where authorized.
- Support redundant collector deployments.

Use mutual TLS and short-lived enrollment credentials for collector registration.

Prevent collectors from accessing devices outside their assigned scope.

This architecture must allow a centralized Stratum instance to manage isolated and geographically distributed networks without exposing switch management APIs to the public internet.

---

### 24. Alerting and Notifications

Provide configurable alerting for:

- Device offline.
- Interface offline.
- Interface errors.
- High bandwidth utilization.
- Hardware failures.
- Temperature warnings.
- Power supply failures.
- Fan failures.
- CPU utilization.
- Memory utilization.
- vPC degradation.
- BGP neighbor failures.
- OSPF adjacency failures.
- EVPN fabric failures.
- Configuration changes.
- Configuration compliance failures.
- Failed backups.
- Failed automation jobs.
- Collector failures.

Support notification delivery through:

- SMTP email.
- Microsoft Teams.
- Slack.
- Discord.
- Generic webhooks.
- Optional external incident management platforms.

Support:

- Alert acknowledgments.
- Maintenance windows.
- Alert suppression.
- Alert grouping.
- Escalation policies.
- Deduplication.
- Dependency-aware suppression.
- Automatic incident resolution when supported by collected evidence.

Avoid alert storms when an upstream device or collector fails.

---

### 25. Application Scalability and Polling

Design for environments ranging from a two-switch home lab to enterprise networks containing thousands of devices.

Use asynchronous polling and distributed worker execution.

Polling intervals must be configurable.

Suggested starting defaults:

- Device reachability: 30 seconds.
- Interface operational status: 60 seconds.
- Interface counters: 60 seconds.
- Hardware health: 60 seconds.
- CPU and memory: 60 seconds.
- Neighbor discovery: 5 minutes.
- Endpoint discovery: 5 minutes.
- Routing and fabric health: 60 seconds.
- Hardware inventory: 24 hours.
- Configuration drift: 15 minutes.
- Configuration backups: 24 hours.

Implement:

- Adaptive polling.
- Per-device concurrency limits.
- Global worker concurrency limits.
- Exponential backoff.
- Polling jitter.
- API request batching where supported.
- Intelligent caching.
- Duplicate job prevention.
- Collector workload balancing.
- Historical metric aggregation.
- Configurable retention policies.
- Backpressure handling.

Prioritize protecting the switch control plane.

Do not send excessive API requests to older Nexus platforms.

Support per-device polling profiles and performance limits.

Streaming telemetry should supplement or replace selected polling functions where supported.

---

### 26. Navigation Structure

Create the following primary sidebar navigation:

OVERVIEW
- Dashboard
- Network Health
- Incidents

NETWORK
- Devices
- Interfaces
- Port Analytics
- Clients
- Topology
- Path Explorer

SWITCHING
- VLANs
- Port Channels
- Spanning Tree
- vPC Domains

ROUTING
- Routing Overview
- VRFs
- Interfaces and SVIs
- Static Routes
- OSPF
- BGP
- First-Hop Redundancy
- Routing Tables

FABRICS
- Fabric Overview
- Fabric Designer
- Spine and Leaf Switches
- EVPN
- VXLAN
- VTEPs
- Tenants
- Networks and VNIs

AUTOMATION
- Workflows
- Configuration Templates
- Scheduled Jobs
- Deployment History

CHANGEGUARD
- Change Requests
- Pending Approvals
- Configuration History
- Configuration Backups
- Configuration Drift
- Compliance
- Rollback History

OPERATIONS
- Log Explorer
- Alerts
- Reports
- SSH Sessions
- Diagnostics

ADMINISTRATION
- Organizations
- Sites
- Remote Collectors
- Credential Profiles
- Users
- Roles and Permissions
- Authentication
- Integrations
- System Health
- Application Settings

Navigation items should dynamically reflect user permissions and available functionality.

---

### 27. Testing and Quality Requirements

Create comprehensive automated testing.

Include:

- Backend unit tests.
- Frontend component tests.
- API integration tests.
- Device driver tests.
- NX-API response parsing tests.
- Configuration generation tests.
- Configuration rollback tests.
- ChangeGuard workflow tests.
- Multi-device failure recovery tests.
- RBAC tests.
- Organization isolation tests.
- SSH gateway security tests.
- Database migration tests.
- Docker deployment tests.
- Kubernetes deployment validation.
- Browser-based end-to-end tests.

Build a simulated network environment containing:

- Nexus 3172PQ switches.
- Nexus 9300 switches.
- A vPC pair.
- Downstream switches.
- A spine-leaf fabric.
- EVPN/VXLAN networks.
- Multiple VRFs.
- Multiple tenants.
- Simulated endpoints.
- Failed interfaces.
- Routing failures.
- Configuration drift.
- Hardware alerts.

Use realistic, sanitized NX-API response fixtures.

Clearly label simulation mode.

Never mix simulated devices or metrics with production inventory without explicit visual identification.

The application must function with real switches, not only simulated data.

---

### 28. Documentation Requirements

Generate complete documentation in the repository.

Include:

- README.md.
- AGENTS.md.
- Architecture documentation.
- Development instructions.
- Docker installation guide.
- Kubernetes installation guide.
- Helm deployment guide.
- Cisco Nexus onboarding guide.
- NX-API enablement guide.
- Device compatibility matrix.
- Credential configuration guide.
- Firewall and connectivity requirements.
- Security hardening guide.
- Backup and disaster recovery guide.
- High-availability deployment guide.
- API documentation.
- Database architecture documentation.
- Device driver development guide.
- ChangeGuard operating guide.
- vPC orchestration guide.
- EVPN/VXLAN orchestration guide.
- Troubleshooting guide.

Maintain a ROADMAP.md file containing development milestones.

Maintain a FEATURE_STATUS.md file identifying functionality as:

- Planned.
- In development.
- Implemented.
- Tested with simulated devices.
- Validated against physical hardware.
- Unsupported.

Do not mark a feature complete merely because its frontend page exists.

---

### 29. Development Execution Plan

Develop the platform incrementally using production-quality implementation standards.

Phase 1: Foundation

- Repository architecture.
- Docker deployment.
- Database models.
- Authentication.
- RBAC.
- Application branding.
- Navigation.
- Device inventory.
- Cisco NX-API integration.
- Device capability detection.

Phase 2: Monitoring and Visibility

- Device polling.
- Historical telemetry.
- Hardware health.
- Interface visualization.
- Port analytics.
- Client discovery.
- Network dashboard.

Phase 3: Topology and Troubleshooting

- CDP and LLDP discovery.
- Physical topology.
- Logical topology.
- Historical topology.
- Path Explorer.
- Browser-based SSH terminal.

Phase 4: Configuration Management

- Configuration backups.
- Configuration history.
- Configuration diffs.
- Configuration drift.
- ChangeGuard.
- Approval workflows.
- Checkpoint and rollback.
- Individual interface management.
- VLAN management.

Phase 5: Advanced Switching

- Port-channel orchestration.
- vPC monitoring.
- vPC configuration wizard.
- Spanning-tree management.
- Multi-device configuration workflows.

Phase 6: Routing and Fabric Orchestration

- VRF management.
- Routing protocol visibility.
- Routing configuration.
- EVPN/VXLAN visibility.
- Fabric discovery.
- Fabric designer.
- Tenant provisioning.
- Coordinated fabric deployment.

Phase 7: Enterprise Operations

- Automation workflows.
- Centralized logging.
- Alerting.
- Advanced analytics.
- Compliance.
- Reports.
- Distributed collectors.

Phase 8: Enterprise Scalability

- Kubernetes deployments.
- Helm charts.
- High availability.
- Performance testing.
- Security hardening.
- Disaster recovery testing.
- Production deployment documentation.

Each phase must produce working, testable functionality.

Do not prioritize visual mockups over actual backend functionality.

---

### 30. Instructions for Codex

Begin by examining the existing repository, project structure, and branding assets.

Preserve existing functional code and assets where appropriate.

Do not unnecessarily replace existing working components.

Create a detailed implementation plan and record it in ROADMAP.md.

Establish the architecture, database schema, driver abstractions, security model, and deployment structure before implementing advanced features.

Maintain compatibility with Docker and Kubernetes throughout development.

Use official Cisco NX-OS documentation to validate API requests, command syntax, feature support, and hardware compatibility.

Never invent API endpoints, unsupported NX-OS commands, or nonexistent device capabilities.

If hardware-specific behavior cannot be verified, document the limitation and mark the feature as requiring physical hardware validation.

Implement real API integrations rather than fake dashboard statistics.

Every action button must perform a real implemented operation or be explicitly marked unavailable.

Do not introduce hardcoded production inventory, credentials, telemetry, or configuration data.

Implement database migrations for all schema changes.

Write automated tests alongside features.

Run tests, linting, type checking, and deployment validation before marking milestones complete.

Maintain a clean, modular, maintainable codebase.

Make reasonable technical decisions autonomously, but document significant architectural decisions.

Do not perform live configuration changes against production switches during application development or automated testing.

The application should default to monitoring-only mode until an administrator explicitly enables configuration management.

Continue implementing the project in logical milestones rather than stopping after scaffolding or producing only an implementation plan.

The final objective is to create a genuinely useful, commercial-quality enterprise network orchestration platform that can be deployed in a real data center, campus network, or managed service provider environment.

Stratum should provide network engineers with a single authoritative interface for understanding, operating, securing, automating, and orchestrating their network infrastructure.