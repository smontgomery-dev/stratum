# Stratum roadmap

## Delivery gates

The monitoring preview now includes the first multi-vendor and organization workflows. Physical device verification, PostgreSQL concurrency stress, worker isolation review, container smoke tests and lab recovery drills remain open. See [feature status](FEATURE_STATUS.md) for tested boundaries.

1. Run fresh and upgrade migrations on SQLite and PostgreSQL. Verify session revocation, secret handling, concurrent leases, Compose restart and recovery. Validate the 3172PQ with a read-only lab account.
2. Add credential rotation and retirement, counter deltas with reset detection, hardware sensors and endpoint aging. Compare rates with lab readings. Benchmark retention before adding TimescaleDB.
3. Validate Catalyst 17.12 MAC, ARP, LLDP/CDP and interface-rate fixtures against isolated lab captures. Compare NOC totals with physical interfaces and test stacked switches, port channels and overlapping VLANs. Extend coverage vendor by vendor. Resolve LLDP and CDP links by chassis and port. Replay asymmetric and expired links. Require evidence for path hops. Isolate and audit terminal access.
4. Encrypt archives and test restore first. Require immutable plans, review, maintenance windows, preflight and lab rollback evidence before enabling separate write workers.
5. Exercise peer loss and abort unsafe paired changes in simulation.
6. Reconcile observed VRFs, routing and VNIs before adding intent. Validate staged deployments in an isolated fabric.
7. Test organization boundaries across API, queues and storage. Verify alert deduplication, retries and collector recovery during partitions.
8. Benchmark sustained polling load. Test eviction, database failover and disaster restoration. Publish measured limits and offline deployment instructions.

Require tests, lint, type checks, deployment checks and a status update at each gate.

Develop the platform incrementally using production-quality implementation standards.

## Phase 1: Foundation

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

## Phase 2: Monitoring and Visibility

- Device polling.
- Historical telemetry.
- Hardware health.
- Interface visualization.
- Port analytics.
- Client discovery.
- Network dashboard.
- Validate the Catalyst 9800 read-only monitoring preview in an isolated IOS XE 17.12 lab. Compare joined APs and client counts with the controller, check missing permissions and stale data, verify AP association, SSID, RSSI and radio slot mappings, compare client hostnames and IP bindings, follow a controlled roam between two lab APs and check the signal timeline. Measure collection time and storage at the expected station count.

## Phase 3: Topology and Troubleshooting

- CDP and LLDP discovery.
- Physical topology.
- Logical topology.
- Historical topology.
- Path Explorer.
- Verify the browser SSH preview in an isolated lab. Check real switch authorization, host key failures, revocation, proxy behavior and AAA accounting.

## Phase 4: Configuration Management

- Configuration backups.
- Configuration history.
- Configuration diffs.
- Configuration drift.
- ChangeGuard.
- Approval workflows.
- Checkpoint and rollback.
- Individual interface management.
- VLAN management.

## Phase 5: Advanced Switching

- Port-channel orchestration.
- vPC monitoring.
- Validate the guided vPC wizard on two isolated Nexus peers. Check timed reversion during management loss, health failures, a worker restart and asymmetric confirmation before considering deployment. Add adoption and downstream vPC workflows after recovery tests.
- Spanning-tree management.
- Multi-device configuration workflows.

## Phase 6: Routing and Fabric Orchestration

- VRF management.
- Compare reported paths and peers with isolated devices on every supported release. Add per-VRF and per-address-family coverage and alert history.
- Validate guided switch and routing plans in the lab. Extend managed change protection to routing before adding unattended application.
- EVPN/VXLAN visibility.
- Fabric discovery.
- Fabric designer.
- Tenant provisioning.
- Coordinated fabric deployment.

## Phase 7: Enterprise Operations

- Automation workflows.
- Centralized logging.
- Alerting.
- Advanced analytics.
- Compliance.
- Reports.
- Verify the [remote monitoring connector](docs/connectors.md) across a real lab WAN. Exercise certificate rotation, redundant connector pairs (shared and active/standby) under load and failover, prolonged partitions, large controller reports and upgrades, including an automatic connector update and a forced rollback on Docker and Windows hosts. Evaluate durable buffering and separately authorized automation after isolation review.

## Phase 8: Enterprise Scalability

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
